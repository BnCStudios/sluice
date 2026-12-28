#ifndef SLUICE_ZIG_TLS_HARNESS_H
#define SLUICE_ZIG_TLS_HARNESS_H

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

// Macros that some systems define in ways Zig cannot translate.
static void doNothing(int unused) { (void)unused; }

static inline void ignorePipeSignal(void) { signal(SIGPIPE, doNothing); }

static void onCrash(int number) {
  (void)number;
  static const char text[] = "shim: crashed\n";
  if (write(2, text, sizeof(text) - 1) < 0) _exit(90);
  _exit(90);
}

static inline void reportCrashes(void) {
  static const int crashes[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP};
  for (size_t i = 0; i < sizeof(crashes) / sizeof(crashes[0]); i++) signal(crashes[i], onCrash);
}

static int printLine(const char *text, size_t length, void *unused) {
  (void)unused;
  return write(2, text, length) == (ssize_t)length;
}

static inline void printErrors(void) { ERR_print_errors_cb(printLine, 0); }

#endif
