#!/bin/sh
# svvs_au_cmd.sh - SVID / SVVS Utilities & Shell Verification Suite (AU_CMD)
PASS=0
FAIL=0

chk() {
	NAME="$1"
	shift
	if "$@" >/dev/null 2>&1; then
		echo "  [PASS] AU_CMD: $NAME"
		PASS=`expr $PASS + 1`
	else
		echo "  [FAIL] AU_CMD: $NAME"
		FAIL=`expr $FAIL + 1`
	fi
}

TDIR=/tmp/svvs_cmd_$$
mkdir $TDIR

# Basic file & text utilities
echo "cherry" > $TDIR/a
echo "apple" >> $TDIR/a
echo "banana" >> $TDIR/a
echo "apple" >> $TDIR/a

chk "sort_uniq" sh -c "sort $TDIR/a | uniq | wc -l | grep 3"
chk "grep_match" grep banana $TDIR/a
chk "sed_subst" sh -c "sed 's/banana/orange/' $TDIR/a | grep orange"
chk "tr_upper" sh -c "echo abc | tr '[a-z]' '[A-Z]' | grep ABC"
chk "expr_arith" sh -c "test \`expr 6 '*' 7\` -eq 42"
chk "dd_copy" sh -c "dd if=$TDIR/a of=$TDIR/b bs=8 && cmp $TDIR/a $TDIR/b"
chk "sum_match" sh -c "test \"\`sum $TDIR/a | awk '{print \$1}'\`\" = \"\`sum $TDIR/b | awk '{print \$1}'\`\""
chk "cpio_roundtrip" sh -c "cd $TDIR && ls a b | cpio -oc > $TDIR/arc.cpio && mkdir $TDIR/out && cd $TDIR/out && cpio -id < $TDIR/arc.cpio && cmp $TDIR/a $TDIR/out/a"

# Optional awk / diff checks if installed
if [ -x /usr/bin/awk -o -x /bin/awk ]; then
	chk "awk_sum" sh -c "echo '10 20 30' | awk '{print \$1+\$2+\$3}' | grep 60"
fi
if [ -x /bin/diff -o -x /usr/bin/diff ]; then
	chk "diff_eq" diff $TDIR/a $TDIR/b
fi

rm -rf $TDIR
echo "AU_CMD SUMMARY: $PASS passed, $FAIL failed"
test $FAIL -eq 0
