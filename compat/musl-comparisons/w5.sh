export LANG=C.UTF-8; cd /work; rm -rf t5; mkdir t5; cd t5
seq 1 1000 | fzf --filter=99 | md5sum; gh --version | head -1; lazygit --version | cut -c1-20; restic version | cut -c1-14; export RESTIC_PASSWORD=x; restic init -r r -q; echo hi > f; restic -r r backup f -q; restic -r r snapshots --json | grep -c hostname; restic -r r check -q; echo $?; echo 'export A=1' > .envrc; direnv allow . ; direnv exec . sh -c 'echo $A'; hugo version | cut -c1-12; rclone version | head -1; rclone ls . | grep -c " f"
cat > c.go <<'G'
package main
/*
#include <stdio.h>
#include <pthread.h>
static int twice(int x){ return 2*x; }
*/
import "C"
import ("fmt";"net";"os/user")
func main(){ fmt.Println(C.twice(21)); a,e:=net.LookupHost("localhost"); fmt.Println(len(a)>0,e); u,e:=user.Current(); fmt.Println(u.Username,e) }
G
export HOME=/work GOFLAGS=-p=2 GOTOOLCHAIN=local GOTELEMETRY=off GOCACHE=/work/gocache; go build -o c1 c.go && ./c1; go build -buildmode=pie -o c2 c.go && ./c2; cat > n.go <<'G'
package main
import ("fmt";"net";"os/user")
func main(){ a,e:=net.LookupHost("localhost"); fmt.Println(len(a)>0,e); u,e:=user.Current(); fmt.Println(u.Username,e) }
G
go build -buildmode=pie -o n2 n.go && ./n2; readelf -d n2 | grep -c NEEDED
