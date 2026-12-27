#include <stdio.h>
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <pthread.h>
typedef EGLDisplay (*gpd)(EGLenum,void*,const EGLAttrib*);
static GLuint sh(GLenum t,const char*s){GLuint x=glCreateShader(t);glShaderSource(x,1,&s,0);glCompileShader(x);GLint ok;glGetShaderiv(x,GL_COMPILE_STATUS,&ok);if(!ok)puts("shader");return x;}
static EGLDisplay d;static EGLConfig c;
static void*draw(void*a){
 EGLint ca[]={EGL_CONTEXT_CLIENT_VERSION,2,EGL_NONE},pa[]={EGL_WIDTH,64,EGL_HEIGHT,64,EGL_NONE};
 EGLContext x=eglCreateContext(d,c,EGL_NO_CONTEXT,ca);EGLSurface s=eglCreatePbufferSurface(d,c,pa);
 if(!eglMakeCurrent(d,s,s,x)){printf("current %x\n",eglGetError());return 0;}
 GLuint p=glCreateProgram();glAttachShader(p,sh(GL_VERTEX_SHADER,"attribute vec2 v;varying vec2 u;void main(){u=v;gl_Position=vec4(v,0,1);}"));
 glAttachShader(p,sh(GL_FRAGMENT_SHADER,"precision mediump float;varying vec2 u;void main(){gl_FragColor=vec4(sin(u.x*3.0)*0.5+0.5,u.y*0.5+0.5,length(u),1);}"));
 glLinkProgram(p);glUseProgram(p);static const float v[]={-1,-1,1,-1,0,1};glVertexAttribPointer(0,2,GL_FLOAT,0,0,v);glEnableVertexAttribArray(0);
 glClearColor(0.25,0.5,0.75,1);glClear(GL_COLOR_BUFFER_BIT);glDrawArrays(GL_TRIANGLES,0,3);
 static __thread unsigned char b[64*64*4];glReadPixels(0,0,64,64,GL_RGBA,GL_UNSIGNED_BYTE,b);
 unsigned h=0;for(unsigned i=0;i<sizeof b;i++)h=h*31+b[i];printf("%s %08x %x\n",glGetString(GL_RENDERER)?"ok":"none",h,glGetError());
 eglMakeCurrent(d,0,0,0);return 0;}
int main(){gpd g=(gpd)eglGetProcAddress("eglGetPlatformDisplay");d=g(0x31DD,0,0);EGLint a,b,n;
 if(!eglInitialize(d,&a,&b)){printf("init %x\n",eglGetError());return 1;}
 EGLint ca[]={EGL_SURFACE_TYPE,EGL_PBUFFER_BIT,EGL_RENDERABLE_TYPE,EGL_OPENGL_ES2_BIT,EGL_RED_SIZE,8,EGL_ALPHA_SIZE,8,EGL_NONE};
 eglChooseConfig(d,ca,&c,1,&n);eglBindAPI(EGL_OPENGL_ES_API);printf("%d.%d %d %s\n",a,b,n,eglQueryString(d,EGL_VENDOR));
 draw(0);pthread_t t[3];for(int i=0;i<3;i++){pthread_create(t+i,0,draw,0);pthread_join(t[i],0);}eglTerminate(d);return 0;}
