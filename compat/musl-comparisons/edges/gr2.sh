cd /work/gr2; for g in $(ls | sort -n); do [ -x $g/m ] && { echo "## $g"; sh $g/run.sh 2>&1 | tr -s '\n'; }; done
