/*
 * svvs_ke_os.c - SVID / SVVS Kernel Extension IPC Verification Suite (KE_OS)
 * Pure K&R C for AT&T 3B2 UNIX System V (msgget/semget/shmget)
 */

#include <stdio.h>
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>

extern int errno;
extern char *shmat();

static int passed = 0;
static int failed = 0;
static int got_sigsys = 0;

static int
on_sigsys(sig)
int sig;
{
	got_sigsys = 1;
	signal(SIGSYS, on_sigsys);
	return 0;
}

static void
check(name, cond)
char *name;
int cond;
{
	if (cond) {
		printf("  [PASS] KE_OS: %s\n", name);
		passed++;
	} else {
		printf("  [FAIL] KE_OS: %s (errno=%d)\n", name, errno);
		failed++;
	}
}

struct mymsg {
	long mtype;
	char mtext[16];
};

int
main()
{
	int msqid, semid, shmid;
	struct mymsg sm, rm;
	struct sembuf sb;
	char *shm;

	/* On SVR3 without optional IPC modules linked, msgget/semget/shmget raise SIGSYS */
	signal(SIGSYS, on_sigsys);

	/* 1. Message Queue */
	got_sigsys = 0;
	msqid = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
	if (!got_sigsys && msqid >= 0) {
		sm.mtype = 7L;
		strcpy(sm.mtext, "MSG_3B2");
		check("msgsnd", msgsnd(msqid, &sm, 8, 0) == 0);
		rm.mtype = 0L;
		rm.mtext[0] = '\0';
		check("msgrcv", msgrcv(msqid, &rm, 16, 7L, 0) == 8 && strcmp(rm.mtext, "MSG_3B2") == 0);
		check("msgctl_rmid", msgctl(msqid, IPC_RMID, (struct msqid_ds *)0) == 0);
	} else {
		printf("  [SKIP] KE_OS: msgget not configured in kernel (sigsys=%d errno=%d)\n", got_sigsys, errno);
	}

	/* 2. Semaphore */
	got_sigsys = 0;
	semid = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
	if (!got_sigsys && semid >= 0) {
		sb.sem_num = 0;
		sb.sem_op = 1;
		sb.sem_flg = 0;
		check("semop_inc", semop(semid, &sb, 1) == 0);
		sb.sem_op = -1;
		check("semop_dec", semop(semid, &sb, 1) == 0);
		check("semctl_rmid", semctl(semid, 0, IPC_RMID, 0) == 0);
	} else {
		printf("  [SKIP] KE_OS: semget not configured in kernel (sigsys=%d errno=%d)\n", got_sigsys, errno);
	}

	/* 3. Shared Memory */
	got_sigsys = 0;
	shmid = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
	if (!got_sigsys && shmid >= 0) {
		shm = shmat(shmid, (char *)0, 0);
		check("shmat", !got_sigsys && shm != (char *)-1 && shm != (char *)0);
		if (!got_sigsys && shm != (char *)-1 && shm != (char *)0) {
			strcpy(shm, "SHM_OK");
			check("shm_rw", strcmp(shm, "SHM_OK") == 0);
			check("shmdt", shmdt(shm) == 0);
		}
		check("shmctl_rmid", shmctl(shmid, IPC_RMID, (struct shmid_ds *)0) == 0);
	} else {
		printf("  [SKIP] KE_OS: shmget not configured in kernel (sigsys=%d errno=%d)\n", got_sigsys, errno);
	}

	printf("KE_OS SUMMARY: %d passed, %d failed\n", passed, failed);
	return (failed == 0) ? 0 : 1;
}
