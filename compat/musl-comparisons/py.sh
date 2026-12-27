cd /work/py; export HOME=/work/py; exec setpriv --reuid 1000 --regid 1000 --clear-groups python3 -m test -j${J:-2} --timeout 300 -w "$@"
