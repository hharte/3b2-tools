#!/bin/sh
# svvs_run.sh - Master SVID / SVVS Verification Runner for AT&T 3B2 System V
DIR=`dirname $0`
cd $DIR
TOTAL_FAIL=0

echo "============================================================"
echo "AT&T 3B2 SVID / SVVS Verification Suite"
uname -a
echo "============================================================"

sh ./svvs_au_cmd.sh
if [ $? -ne 0 ]; then TOTAL_FAIL=`expr $TOTAL_FAIL + 1`; fi

CC=""
if [ -x /bin/cc ]; then CC=/bin/cc; fi
if [ -z "$CC" -a -x /usr/bin/cc ]; then CC=/usr/bin/cc; fi
if [ -z "$CC" -a -x /usr/ccs/bin/cc ]; then CC=/usr/ccs/bin/cc; fi

if [ -n "$CC" ]; then
	echo "Compiler found: $CC"
	for t in svvs_ba_os svvs_ba_lib svvs_ke_os; do
		echo "--- Building & running $t ---"
		$CC -O -o /tmp/$t ${t}.c
		if [ $? -ne 0 ]; then
			echo "  [FAIL] compile $t"
			TOTAL_FAIL=`expr $TOTAL_FAIL + 1`
		else
			/tmp/$t
			if [ $? -ne 0 ]; then
				TOTAL_FAIL=`expr $TOTAL_FAIL + 1`
			fi
			rm -f /tmp/$t
		fi
	done
else
	echo "NOTE: C compiler (cc) not installed on this image; running prebuilt binaries if present."
	for t in svvs_ba_os svvs_ba_lib svvs_ke_os; do
		if [ -x ./$t ]; then
			echo "--- Running prebuilt $t ---"
			./$t
			if [ $? -ne 0 ]; then
				TOTAL_FAIL=`expr $TOTAL_FAIL + 1`
			fi
		fi
	done
fi

echo "============================================================"
if [ $TOTAL_FAIL -eq 0 ]; then
	echo "SVVS_ALL_PASS"
	exit 0
else
	echo "SVVS_FAIL ($TOTAL_FAIL suite(s) failed)"
	exit 1
fi
