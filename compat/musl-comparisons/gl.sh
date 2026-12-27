cd /work; [ -f gl.x ] || gcc -O1 gl.c -o gl.x -lEGL -lGLESv2; ./gl.x 2>&1; ./gl.x 2>&1 | md5sum
