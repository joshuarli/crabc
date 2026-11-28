extern char** environ;
static char** g(void){ return environ; }
char** h(void){return g();}
