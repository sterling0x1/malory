// Minimal libretro frontend for Malory lab tests: loads a core + ROM headless, records memory maps,
// reports where each libretro memory region lives (static in the core image, or heap + global pointers),
// then keeps running so external tools can inspect /proc/PID.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>

struct retro_game_info { const char *path; const void *data; size_t size; const char *meta; };
struct retro_memory_descriptor { uint64_t flags; void *ptr; size_t offset; size_t start; size_t select; size_t disconnect; size_t len; const char *addrspace; };
struct retro_memory_map { const struct retro_memory_descriptor *descriptors; unsigned num_descriptors; };
struct retro_variable { const char *key; const char *value; };
struct retro_log_callback { void (*log)(int, const char*, ...); };
struct retro_system_info { const char *library_name, *library_version, *valid_extensions; bool need_fullpath, block_extract; };

static struct retro_memory_descriptor *maps; static unsigned nmaps;
static const char *sysdir = "/tmp";
static char **opts; static int nopts;
static void logcb(int level, const char *fmt, ...) { if (getenv("HARNESS_LOG")) { va_list a; va_start(a, fmt); vfprintf(stderr, fmt, a); va_end(a);} }


// ---- hardware rendering: a surfaceless EGL context on Mesa (llvmpipe), rendering into an offscreen FBO
struct retro_hw_render_callback {
  int context_type; void (*context_reset)(void); uintptr_t (*get_current_framebuffer)(void);
  void *(*get_proc_address)(const char*); bool depth, stencil, bottom_left_origin;
  unsigned version_major, version_minor; bool cache_context; void (*context_destroy)(void); bool debug_context;
};
static struct retro_hw_render_callback *hw; static unsigned fbo;
typedef void *(*egl_proc)(const char*);
static egl_proc egl_get_proc;
static uintptr_t hw_fb(void) { return fbo; }
static void *hw_proc(const char *name) { return egl_get_proc ? egl_get_proc(name) : NULL; }
static bool hw_init(void) {
  void *egl = dlopen("libEGL.so.1", RTLD_NOW | RTLD_GLOBAL); if (!egl) return false;
  void *(*getPlatformDisplay)(unsigned, void*, const intptr_t*) = dlsym(egl, "eglGetPlatformDisplay");
  unsigned (*initialize)(void*, int*, int*) = dlsym(egl, "eglInitialize");
  unsigned (*bindAPI)(unsigned) = dlsym(egl, "eglBindAPI");
  unsigned (*chooseConfig)(void*, const int*, void**, int, int*) = dlsym(egl, "eglChooseConfig");
  void *(*createContext)(void*, void*, void*, const int*) = dlsym(egl, "eglCreateContext");
  unsigned (*makeCurrent)(void*, void*, void*, void*) = dlsym(egl, "eglMakeCurrent");
  egl_get_proc = (egl_proc)dlsym(egl, "eglGetProcAddress");
  void *dpy = getPlatformDisplay(0x31DD /* EGL_PLATFORM_SURFACELESS_MESA */, NULL, NULL);
  int maj, min; if (!dpy || !initialize(dpy, &maj, &min)) { fprintf(stderr, "[harness] egl display/init failed (dpy %p)\n", dpy); return false; }
  bool gles = hw->context_type == 2 || hw->context_type == 4 || hw->context_type == 5;
  bindAPI(gles ? 0x30A0 /* EGL_OPENGL_ES_API */ : 0x30A2 /* EGL_OPENGL_API */);
  int cattr[] = { 0x3040 /* RENDERABLE_TYPE */, gles ? 0x0040 /* ES3 */ : 0x0008 /* OPENGL */, 0x3033 /* SURFACE_TYPE */, 0x0001 /* PBUFFER */, 0x3038 };
  void *cfg; int n; if (!chooseConfig(dpy, cattr, &cfg, 1, &n) || n < 1) { fprintf(stderr, "[harness] no egl config\n"); return false; }
  unsigned vmaj = hw->version_major ? hw->version_major : (gles ? 3 : 3), vmin = hw->version_major ? hw->version_minor : (gles ? 0 : 3);
  int attr[] = { 0x3098 /* MAJOR */, (int)vmaj, 0x30FB /* MINOR */, (int)vmin,
                 0x30FD /* PROFILE_MASK */, hw->context_type == 3 ? 1 /* CORE */ : 2 /* COMPAT */, 0x3038 };
  if (gles) attr[4] = 0x3038;
  void *ctx = createContext(dpy, cfg, NULL, attr);
  fprintf(stderr, "[harness] ctx type %d version %u.%u -> %p\n", hw->context_type, vmaj, vmin, ctx);
  if (!ctx) return false;
  if (!makeCurrent(dpy, NULL, NULL, ctx)) return false;
  void (*genFB)(int, unsigned*) = hw_proc("glGenFramebuffers");
  void (*bindFB)(unsigned, unsigned) = hw_proc("glBindFramebuffer");
  void (*genRB)(int, unsigned*) = hw_proc("glGenRenderbuffers");
  void (*bindRB)(unsigned, unsigned) = hw_proc("glBindRenderbuffer");
  void (*storage)(unsigned, unsigned, int, int) = hw_proc("glRenderbufferStorage");
  void (*attach)(unsigned, unsigned, unsigned, unsigned) = hw_proc("glFramebufferRenderbuffer");
  unsigned rb[2]; genFB(1, &fbo); bindFB(0x8D40, fbo); genRB(2, rb);
  bindRB(0x8D41, rb[0]); storage(0x8D41, 0x8058 /* RGBA8 */, 1024, 1024); attach(0x8D40, 0x8CE0, 0x8D41, rb[0]);
  bindRB(0x8D41, rb[1]); storage(0x8D41, 0x88F0 /* DEPTH24_STENCIL8 */, 1024, 1024); attach(0x8D40, 0x821A, 0x8D41, rb[1]);
  fprintf(stderr, "[harness] EGL %d.%d %s context ready, fbo %u\n", maj, min, gles ? "GLES" : "GL", fbo);
  return true;
}

static bool env(unsigned cmd, void *data) {
  unsigned base = cmd & 0xffff;
  switch (base) {
  case 14: {                                                     // SET_HW_RENDER
    if (getenv("HARNESS_NOGL")) return false;
    hw = data; int t = hw->context_type;
    if (t < 1 || t > 5) return false;                           // no Vulkan
    hw->get_current_framebuffer = hw_fb; hw->get_proc_address = hw_proc; return true; }
  case 56: *(unsigned*)data = 3; return true;                    // GET_PREFERRED_HW_RENDER: OpenGL core

  case 9: *(const char**)data = sysdir; return true;          // GET_SYSTEM_DIRECTORY
  case 31: *(const char**)data = sysdir; return true;         // GET_SAVE_DIRECTORY
  case 10: return true;                                         // SET_PIXEL_FORMAT
  case 27: ((struct retro_log_callback*)data)->log = logcb; return true;
  case 15: {                                                    // GET_VARIABLE
    struct retro_variable *v = data;
    for (int i = 0; i < nopts; i++) { size_t n = strcspn(opts[i], "=");
      if (strlen(v->key) == n && !strncmp(opts[i], v->key, n)) { v->value = opts[i] + n + 1; return true; } }
    v->value = NULL; return false; }
  case 36: {                                                    // SET_MEMORY_MAPS
    const struct retro_memory_map *m = data; nmaps = m->num_descriptors;
    maps = calloc(nmaps, sizeof *maps); memcpy(maps, m->descriptors, nmaps * sizeof *maps); return true; }
  case 52: case 53: *(unsigned*)data = 0; return true;         // core options version
  case 3: *(bool*)data = true; return true;                    // GET_CAN_DUPE (RetroArch says yes)
  default: if (getenv("HARNESS_DEBUG")) fprintf(stderr, "env %u\n", cmd & 0xffff); return false;
  }
}
static void video(const void *d, unsigned w, unsigned h, size_t p) {}
static void audio(int16_t l, int16_t r) {}
static size_t audiob(const int16_t *d, size_t f) { return f; }
static void poll(void) {}
static int16_t input(unsigned port, unsigned dev, unsigned idx, unsigned id) { return 0; }

static uintptr_t lo, hi; static const char *corepath; static uintptr_t segs[16][2]; static int nsegs;
static int phdr(struct dl_phdr_info *i, size_t s, void *d) {
  if (!i->dlpi_name || !strstr(i->dlpi_name, corepath)) return 0;
  for (int k = 0; k < i->dlpi_phnum; k++) if (i->dlpi_phdr[k].p_type == PT_LOAD) {
    uintptr_t a = i->dlpi_addr + i->dlpi_phdr[k].p_vaddr, b = a + i->dlpi_phdr[k].p_memsz;
    if (!lo || a < lo) lo = a; if (b > hi) hi = b; if (nsegs < 16) { segs[nsegs][0] = a; segs[nsegs][1] = b; nsegs++; } }
  return 0;
}
static volatile int stop;
static void onsig(int s) { stop = 1; }

int main(int argc, char **argv) {
  if (getenv("HARNESS_SYSDIR")) sysdir = getenv("HARNESS_SYSDIR");
  if (argc < 3) { fprintf(stderr, "harness core.so rom [frames] [opt=val ...]\n"); return 2; }
  corepath = argv[1]; int frames = argc > 3 ? atoi(argv[3]) : 120;
  opts = argv + 4; nopts = argc > 4 ? argc - 4 : 0;
  void *h = dlopen(corepath, RTLD_NOW | RTLD_LOCAL); if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
#define S(n) n = dlsym(h, #n)
  void (*retro_set_environment)(bool(*)(unsigned, void*)); void (*retro_init)(void);
  void (*retro_set_video_refresh)(void*), (*retro_set_audio_sample)(void*), (*retro_set_audio_sample_batch)(void*),
       (*retro_set_input_poll)(void*), (*retro_set_input_state)(void*);
  bool (*retro_load_game)(const struct retro_game_info*); void (*retro_run)(void);
  void *(*retro_get_memory_data)(unsigned); size_t (*retro_get_memory_size)(unsigned);
  void (*retro_get_system_info)(struct retro_system_info*);
  S(retro_set_environment); S(retro_init); S(retro_set_video_refresh); S(retro_set_audio_sample);
  S(retro_set_audio_sample_batch); S(retro_set_input_poll); S(retro_set_input_state); S(retro_load_game);
  S(retro_run); S(retro_get_memory_data); S(retro_get_memory_size); S(retro_get_system_info);
  struct retro_system_info si = {0}; retro_get_system_info(&si);
  retro_set_environment(env); retro_init();
  retro_set_video_refresh(video); retro_set_audio_sample(audio); retro_set_audio_sample_batch(audiob);
  retro_set_input_poll(poll); retro_set_input_state(input);
  FILE *f = fopen(argv[2], "rb"); fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
  void *rom = malloc(n); fread(rom, 1, n, f); fclose(f);
  struct retro_game_info gi = { argv[2], si.need_fullpath ? NULL : rom, si.need_fullpath ? 0 : n, NULL };
  if (!retro_load_game(&gi)) { fprintf(stderr, "load_game failed\n"); return 1; }
  if (hw) { if (!hw_init()) { fprintf(stderr, "hw context failed\n"); return 1; } if (hw->context_reset) hw->context_reset(); }
  for (int i = 0; i < frames; i++) retro_run();
  dl_iterate_phdr(phdr, NULL);
  printf("core %s %s pid %d image %#lx-%#lx\n", si.library_name, si.library_version, getpid(), lo, hi);
  const char *names[] = {"save", "rtc", "system", "video"};
  for (unsigned id = 0; id < 4; id++) {
    uint8_t *p = retro_get_memory_data(id); size_t z = retro_get_memory_size(id);
    if (!p || !z) continue;
    printf("mem %s %p size %#zx %s", names[id], p, z, ((uintptr_t)p >= lo && (uintptr_t)p < hi) ? "static" : "heap");
    if ((uintptr_t)p >= lo && (uintptr_t)p < hi) printf(" core+%#lx", (uintptr_t)p - lo);
    int shown = 0;                                   // global pointers in the core image that hold p
    for (int g = 0; g < nsegs && !getenv("HARNESS_NOPTRS"); g++)   // SwanStation: some segment pages unreadable
      for (uintptr_t a = (segs[g][0] + 7) & ~7UL; a + 8 <= segs[g][1] && shown < 4; a += 8)
        if (*(uintptr_t*)a == (uintptr_t)p) { printf(" ptr@core+%#lx", a - lo); shown++; }
    printf(" first16");
    for (int k = 0; k < 16 && k < (int)z; k++) printf(" %02x", p[k]);
    printf("\n");
  }
  for (unsigned i = 0; i < nmaps; i++)
    printf("map %u flags %#lx ptr %p off %#zx start %#zx select %#zx disc %#zx len %#zx %s\n", i, maps[i].flags,
           maps[i].ptr, maps[i].offset, maps[i].start, maps[i].select, maps[i].disconnect, maps[i].len,
           maps[i].addrspace ? maps[i].addrspace : "");
  printf("ready\n"); fflush(stdout);
  if (getenv("HARNESS_STAY")) {                       // keep emulating for external tests
    signal(SIGTERM, onsig); signal(SIGINT, onsig);
    struct timespec t = {0, 16666667};
    while (!stop) { retro_run(); nanosleep(&t, NULL); }
    if (getenv("HARNESS_QUIT")) {                    // a RetroArch-like quit: unload, deinit, exit
      void (*unload)(void) = dlsym(h, "retro_unload_game"); void (*deinit)(void) = dlsym(h, "retro_deinit");
      fprintf(stderr, "quitting\n");
      if (unload) unload();
      if (deinit) deinit();
      fprintf(stderr, "quit done\n");
    }
  }
  return 0;
}
