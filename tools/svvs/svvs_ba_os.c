/*
 * svvs_ba_os.c - SVID / SVVS Base Operating System (BA_OS) Verification Suite
 * Pure K&R C for AT&T 3B2 UNIX System V (SVR2.0.5 through SVR4.1ES)
 */

#include <stdio.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/times.h>

extern int errno;
extern char *sbrk();
extern long lseek();

static int passed = 0;
static int failed = 0;
static int sig_caught = 0;

static void
check(name, cond)
char *name;
int cond;
{
	if (cond) {
		printf("  [PASS] BA_OS: %s\n", name);
		passed++;
	} else {
		printf("  [FAIL] BA_OS: %s (errno=%d)\n", name, errno);
		failed++;
	}
}

static int
on_usr1(sig)
int sig;
{
	sig_caught = sig;
	return 0;
}

int
main()
{
	struct utsname u;
	struct stat st;
	struct tms tm;
	int fd, fd2, pfd[2], pid, status, n;
	char buf[64];
	char *p1, *p2;
	int oldmask;

	/* 1. uname() */
	check("uname", uname(&u) >= 0 && u.sysname[0] != '\0');

	/* 2. getpid / getppid / getuid / getgid */
	check("getpid_getppid", getpid() > 0 && getppid() > 0);
	check("getuid_getgid", getuid() >= 0 && getgid() >= 0);

	/* 3. umask() */
	oldmask = umask(027);
	check("umask_roundtrip", umask(oldmask) == 027);

	/* 4. open / write / lseek / read / stat / fstat / dup / fcntl / unlink */
	unlink("/tmp/svvs_test1");
	fd = open("/tmp/svvs_test1", O_RDWR | O_CREAT | O_TRUNC, 0644);
	check("open_creat", fd >= 0);
	if (fd >= 0) {
		n = write(fd, "AT&T_3B2_SVVS_TEST", 18);
		check("write_18", n == 18);
		check("lseek_set", lseek(fd, 5L, 0) == 5L);
		n = read(fd, buf, 3);
		buf[3] = '\0';
		check("read_slice", n == 3 && buf[0] == '3' && buf[1] == 'B' && buf[2] == '2');
		check("fstat_size", fstat(fd, &st) == 0 && st.st_size == 18);
		fd2 = dup(fd);
		check("dup_fd", fd2 >= 0 && fd2 != fd);
		if (fd2 >= 0) {
			lseek(fd2, 0L, 0);
			n = read(fd2, buf, 4);
			check("dup_read", n == 4 && buf[0] == 'A' && buf[3] == 'T');
			close(fd2);
		}
		check("fcntl_getfl", fcntl(fd, F_GETFL, 0) >= 0);
		close(fd);
	}
	check("stat_file", stat("/tmp/svvs_test1", &st) == 0 && st.st_size == 18);
	check("chmod_file", chmod("/tmp/svvs_test1", 0600) == 0);
	check("access_file", access("/tmp/svvs_test1", 4) == 0);

	/* 5. link / unlink */
	unlink("/tmp/svvs_test1_lnk");
	check("link_file", link("/tmp/svvs_test1", "/tmp/svvs_test1_lnk") == 0);
	check("stat_nlink2", stat("/tmp/svvs_test1", &st) == 0 && st.st_nlink == 2);
	check("unlink_both", unlink("/tmp/svvs_test1_lnk") == 0 && unlink("/tmp/svvs_test1") == 0);

	/* 6. pipe + fork + wait */
	check("pipe_create", pipe(pfd) == 0);
	pid = fork();
	if (pid == 0) {
		close(pfd[0]);
		write(pfd[1], "PIPEOK", 6);
		close(pfd[1]);
		_exit(42);
	}
	check("fork_parent", pid > 0);
	close(pfd[1]);
	n = read(pfd[0], buf, 6);
	buf[6] = '\0';
	close(pfd[0]);
	status = 0;
	check("wait_child", wait(&status) == pid && ((status >> 8) & 0xFF) == 42);
	check("pipe_data", n == 6 && buf[0] == 'P' && buf[5] == 'K');

	/* 7. signal + kill */
	sig_caught = 0;
	signal(SIGUSR1, on_usr1);
	kill(getpid(), SIGUSR1);
	check("signal_kill_usr1", sig_caught == SIGUSR1);

	/* 8. sbrk */
	p1 = sbrk(4096);
	p2 = sbrk(0);
	check("sbrk_grow", p1 != (char *)-1 && (p2 - p1) >= 4096);

	/* 9. times */
	check("times_call", times(&tm) != (long)-1);

	printf("BA_OS SUMMARY: %d passed, %d failed\n", passed, failed);
	return (failed == 0) ? 0 : 1;
}
