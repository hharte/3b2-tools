/*
 * svvs_ba_lib.c - SVID / SVVS Base Library & MAU Floating-Point Suite (BA_LIB)
 * Pure K&R C for AT&T 3B2 UNIX System V (SVR2.0.5 through SVR4.1ES)
 */

#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <setjmp.h>

extern char *malloc();
extern char *calloc();
extern char *realloc();
extern int atoi();
extern long atol();

static int passed = 0;
static int failed = 0;
static jmp_buf jbuf;

static void
check(name, cond)
char *name;
int cond;
{
	if (cond) {
		printf("  [PASS] BA_LIB: %s\n", name);
		passed++;
	} else {
		printf("  [FAIL] BA_LIB: %s\n", name);
		failed++;
	}
}

static int
int_cmp(a, b)
char *a;
char *b;
{
	int ia, ib;
	ia = *(int *)a;
	ib = *(int *)b;
	return (ia < ib) ? -1 : ((ia > ib) ? 1 : 0);
}

static void
do_longjmp()
{
	longjmp(jbuf, 77);
}

int
main()
{
	FILE *fp;
	char buf[128];
	char *mem;
	int arr[8];
	int i, val, jret;
	double a, b, c, d;
	float fa, fb, fc;

	/* 1. stdio */
	fp = fopen("/tmp/svvs_stdio", "w");
	check("fopen_w", fp != NULL);
	if (fp != NULL) {
		fprintf(fp, "line1 %d %x\nline2 %s\n", 1234, 0x2b, "3b2");
		fclose(fp);
	}
	fp = fopen("/tmp/svvs_stdio", "r");
	check("fopen_r", fp != NULL);
	if (fp != NULL) {
		check("fgets_1", fgets(buf, sizeof(buf), fp) != NULL && strncmp(buf, "line1 1234 2b", 13) == 0);
		check("fgets_2", fgets(buf, sizeof(buf), fp) != NULL && strncmp(buf, "line2 3b2", 9) == 0);
		fseek(fp, 0L, 0);
		check("ftell_0", ftell(fp) == 0L);
		fclose(fp);
	}
	unlink("/tmp/svvs_stdio");

	/* 2. sprintf / sscanf */
	sprintf(buf, "%s:%d:%04x", "SVVS", -42, 0x01a3);
	check("sprintf", strcmp(buf, "SVVS:-42:01a3") == 0);
	val = 0;
	check("sscanf", sscanf("9876", "%d", &val) == 1 && val == 9876);

	/* 3. string & ctype */
	strcpy(buf, "Hello");
	strcat(buf, ", 3B2!");
	check("strcpy_strcat", strcmp(buf, "Hello, 3B2!") == 0 && strlen(buf) == 11);
	check("strchr_strrchr", strchr(buf, '3') == buf + 7 && strrchr(buf, 'l') == buf + 3);
	check("ctype", isalpha('A') && isdigit('9') && isspace(' ') && toupper('z') == 'Z' && tolower('M') == 'm');

	/* 4. atoi / atol / malloc / calloc / realloc */
	check("atoi_atol", atoi("-32100") == -32100 && atol("12345678") == 12345678L);
	mem = malloc(256);
	check("malloc_256", mem != NULL);
	if (mem != NULL) {
		for (i = 0; i < 256; i++)
			mem[i] = (char)(i & 0x7F);
		mem = realloc(mem, 512);
		check("realloc_512", mem != NULL && mem[123] == 123);
		free(mem);
	}

	/* 5. qsort */
	arr[0] = 42; arr[1] = -5; arr[2] = 100; arr[3] = 0;
	arr[4] = 17; arr[5] = 17; arr[6] = -99; arr[7] = 8;
	qsort((char *)arr, 8, sizeof(int), int_cmp);
	check("qsort", arr[0] == -99 && arr[1] == -5 && arr[2] == 0 && arr[7] == 100);

	/* 6. setjmp / longjmp */
	jret = setjmp(jbuf);
	if (jret == 0) {
		do_longjmp();
	}
	check("setjmp_longjmp", jret == 77);

	/* 7. IEEE 754 Floating-Point / WE 32106 MAU */
	a = 3.5;
	b = 2.25;
	c = a * b;		/* 7.875 exact */
	d = c / 1.5;		/* 5.25 exact */
	check("fp_double_mul_div", c == 7.875 && d == 5.25);
	check("fp_double_add_sub", (a + b) == 5.75 && (a - b) == 1.25);
	fa = 12.5;
	fb = 0.5;
	fc = fa * fb + 1.75;	/* 8.0 exact */
	check("fp_float_ops", fc == 8.0);
	check("fp_int_conv", (int)(d * 4.0) == 21 && (double)(-1234) == -1234.0);

	printf("BA_LIB SUMMARY: %d passed, %d failed\n", passed, failed);
	return (failed == 0) ? 0 : 1;
}
