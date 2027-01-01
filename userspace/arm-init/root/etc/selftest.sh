#!/bin/ash
# Check multiple processes, the writable /tmp and the kernel's own work on
# this architecture. Needs no input, so it can run on a machine without a
# keyboard driver.
failed=0
check() {
    if [ "$2" = "$3" ]; then
        echo "ok   $1"
    else
        echo "FAIL $1: expected '$3', got '$2'"
        failed=1
    fi
}

dir=/tmp/selftest.$$
mkdir "$dir" && cd "$dir" || exit 1

check "machine" "$(uname -m)" aarch64
check "architecture" "$(/init | tail -n 1)" "AArch64 checks passed"

# Processes
check "pipeline" "$(seq 1 1000 | grep 7 | sort -rn | head -n 1)" 997
(exit 7)
check "exit status" $? 7
sleep 1 & one=$!
sleep 1 & two=$!
check "background jobs" "$(ps | grep -c '[s]leep 1')" 2
wait $one $two
check "wait" $? 0
sleep 100 & job=$!
kill $job
wait $job
check "kill" $? 143
trap 'caught=yes' USR1
kill -USR1 $$
check "trap" "$caught" yes
i=0
while [ $i -lt 50 ]; do
    (: $i) &
    i=$((i + 1))
done
wait
check "50 processes" "$(ps | grep -c '[d]efunct')" 0

# The volatile filesystem
echo first > file
echo second >> file
check "append" "$(cat file | tr '\n' ' ')" "first second "
mkdir -p a/b
mv file a/b/renamed
check "rename" "$(cat a/b/renamed | wc -l)" 2
ln a/b/renamed hard
ln -s a/b/renamed soft
check "links" "$(cat hard soft | wc -l)" 4
dd if=/dev/urandom of=big bs=64k count=64 2>/dev/null
cp big copy
check "copy" "$(md5sum < copy)" "$(md5sum < big)"
gzip copy && gunzip copy.gz
check "gzip" "$(md5sum < copy)" "$(md5sum < big)"
truncate -s 5 hard
check "truncate" "$(cat soft)" first
mkfifo pipe
(echo through the fifo > pipe) &
check "fifo" "$(cat pipe)" "through the fifo"
check "awk" "$(awk 'BEGIN { printf "%.3f", 355 / 113 }')" 3.142
rm -r a hard soft big copy pipe
check "removal" "$(ls | wc -l)" 0
check "read-only root" "$(touch /etc/new 2>&1 | grep -c 'Read-only file system')" 1

cd / && rm -r "$dir"
if [ $failed = 0 ]; then
    echo "All self-tests passed"
else
    echo "Some self-tests FAILED"
fi
exit $failed
