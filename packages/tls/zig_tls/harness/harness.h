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

static int printLine(const char *text, size_t length, void *unused) {
  (void)unused;
  return write(2, text, length) == (ssize_t)length;
}

static inline void printErrors(void) { ERR_print_errors_cb(printLine, 0); }

#endif
