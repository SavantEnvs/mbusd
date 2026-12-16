/*
 * mbusd_driver.c - file-input driver for the mbusd Modbus TCP -> RTU gateway.
 *
 * mbusd is a daemon: its whole protocol engine is conn_loop() (src/conn.c), a select() loop
 * over the listening TCP socket, the client connections and the serial line. It never returns.
 * This driver runs the REAL program -- upstream main() compiled as mbusd_main() -- in a thread,
 * pointed at a pseudo-terminal (the "serial line") and an ephemeral loopback TCP port, and
 * plays both peers from the input file:
 *
 *   - Modbus TCP clients (MBAP header + PDU), several connections at once, opened and closed
 *     at any point (conn_open/conn_close, modbus_check_header, the per-FC length fixing,
 *     the queue of connections; the mining fix 874ce63 is in conn_close()),
 *   - the RTU slave on the pty master: it reads the request mbusd wrote to the serial line and
 *     answers with input bytes (offset search, length inference, CRC check, local-echo discard,
 *     retries, error responses).
 *
 * Each input is its own process (AFL file input): mbusd keeps global state (queue, tty, cfg).
 *
 * Two input formats (MBUSD_MODE at compile time):
 *
 * MBUSD_MODE_SESSION (target mbusd_session):
 *   byte 0: options (see opts_to_argv)
 *   then records: op = b & 7, slot = (b >> 3) & 3, flag = (b >> 5)
 *     0 OPEN    connect client <slot>
 *     1 SEND    n = next byte; send the next n raw bytes on <slot>
 *     2 CLOSE   close <slot> (flag bit0: abortive close, RST)
 *     3 REPLY   wait for mbusd's RTU request on the line; n = next byte; slave sends n bytes
 *     4 REPLYC  as REPLY, then a correct Modbus CRC16 of those bytes
 *     5 ECHO    as REPLYC, preceded by an echo of the request (RS-485 local echo)
 *     6 DRAIN   read whatever responses are pending on the clients
 *     7 FRAME   unit, fc, n = next 3 bytes; send an MBAP header with a consistent length
 *               followed by unit, fc and the next n data bytes on <slot>
 *
 * MBUSD_MODE_RTU (target mbusd_rtu): one request, the input is the slave's answer.
 *   byte 0: options; byte 1: reply flags (bit0 echo the request first, bit1 append CRC16,
 *   bit2 answer a retry too); bytes 2..3: unit, fc; byte 4: n; n request data bytes
 *   (sent in a consistent MBAP frame); the rest: the slave's reply, written in chunks
 *   [len][bytes]...
 *
 * Waiting: the peers wait for mbusd with poll() on the sockets / pty, bounded so a request that
 * never comes (an incomplete frame) moves the script on. This is I/O pacing of the two peers,
 * not a watchdog: nothing here ends the process on a deadline. At the end the driver sends
 * SIGTERM to the mbusd thread, which exits through mbusd's own signal path (sig_exec()).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

int mbusd_main(int argc, char *argv[]);
extern int server_sd; /* src/main.c: the listening socket, set by conn_init() */

#define NSLOTS 4
#define MAXIN 65536

static const unsigned char *in;
static size_t inlen, inpos;
static int slots[NSLOTS] = {-1, -1, -1, -1};
static int master_fd = -1;
static unsigned short port;
static int respwait_ms;
static pthread_t daemon_thread;
static int verbose;

static int next(unsigned char *b)
{
  if (inpos >= inlen) return 0;
  *b = in[inpos++];
  return 1;
}

static size_t take(const unsigned char **p, size_t n)
{
  if (n > inlen - inpos) n = inlen - inpos;
  *p = in + inpos;
  inpos += n;
  return n;
}

/* Modbus RTU CRC16 (poly 0xA001, init 0xFFFF), low byte first on the wire. */
static void crc16(const unsigned char *p, size_t n, unsigned char out[2])
{
  unsigned int crc = 0xffff;
  for (size_t i = 0; i < n; i++) {
    crc ^= p[i];
    for (int b = 0; b < 8; b++) crc = (crc & 1) ? (crc >> 1) ^ 0xa001 : crc >> 1;
  }
  out[0] = crc & 0xff;
  out[1] = (crc >> 8) & 0xff;
}

static void write_all(int fd, const unsigned char *p, size_t n)
{
  while (n) {
    ssize_t rc = (fd == master_fd) ? write(fd, p, n) : send(fd, p, n, MSG_NOSIGNAL);
    if (rc < 0 && (errno == EINTR || errno == EAGAIN)) {
      struct pollfd pfd = {fd, POLLOUT, 0};
      poll(&pfd, 1, 10);
      continue;
    }
    if (rc <= 0) return;
    p += rc;
    n -= rc;
  }
}

/* --- TCP client side --- */

static void op_open(int k)
{
  if (slots[k] >= 0) return;
  int sd = socket(AF_INET, SOCK_STREAM, 0);
  if (sd < 0) return;
  struct sockaddr_in a = {0};
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (connect(sd, (struct sockaddr *)&a, sizeof(a)) != 0) {
    close(sd);
    return;
  }
  int one = 1;
  setsockopt(sd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  fcntl(sd, F_SETFL, fcntl(sd, F_GETFL) | O_NONBLOCK);
  slots[k] = sd;
}

static void op_close(int k, int abortive)
{
  if (slots[k] < 0) return;
  if (abortive) {
    struct linger l = {1, 0};
    setsockopt(slots[k], SOL_SOCKET, SO_LINGER, &l, sizeof(l));
  }
  close(slots[k]);
  slots[k] = -1;
}

static void op_send(int k, const unsigned char *p, size_t n)
{
  if (slots[k] < 0 || !n) return;
  write_all(slots[k], p, n);
}

static void op_frame(int k, unsigned char unit, unsigned char fc, const unsigned char *d, size_t n)
{
  static unsigned short tid;
  unsigned char f[6 + 2 + 255];
  tid++;
  f[0] = tid >> 8;
  f[1] = tid & 0xff;
  f[2] = 0;
  f[3] = 0;
  f[4] = (n + 2) >> 8;
  f[5] = (n + 2) & 0xff;
  f[6] = unit;
  f[7] = fc;
  memcpy(f + 8, d, n);
  op_send(k, f, 8 + n);
}

/* Read pending responses from every client; a closed peer frees its slot. */
static void op_drain(int wait_ms)
{
  struct pollfd pfd[NSLOTS];
  int n = 0, idx[NSLOTS];
  for (int k = 0; k < NSLOTS; k++)
    if (slots[k] >= 0) {
      pfd[n].fd = slots[k];
      pfd[n].events = POLLIN;
      idx[n++] = k;
    }
  if (!n) return;
  if (poll(pfd, n, wait_ms) <= 0) return;
  for (int i = 0; i < n; i++) {
    if (!(pfd[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
    unsigned char buf[1024];
    ssize_t rc = recv(pfd[i].fd, buf, sizeof(buf), 0);
    if (verbose && rc > 0) {
      fprintf(stderr, "driver: client %d got", idx[i]);
      for (ssize_t j = 0; j < rc; j++) fprintf(stderr, " %02x", buf[j]);
      fprintf(stderr, "\n");
    }
    if (rc == 0 || (rc < 0 && errno != EAGAIN && errno != EINTR)) op_close(idx[i], 0);
  }
}

/* --- RTU slave side (pty master) --- */

/* Wait for mbusd's request on the serial line and read it. Returns its length (0: none came). */
static size_t read_request(unsigned char *req, size_t cap)
{
  size_t got = 0;
  int wait = respwait_ms + 50;
  for (;;) {
    struct pollfd pfd = {master_fd, POLLIN, 0};
    if (poll(&pfd, 1, wait) <= 0 || !(pfd.revents & POLLIN)) break;
    ssize_t rc = read(master_fd, req + got, cap - got);
    if (rc <= 0) break;
    got += rc;
    if (got == cap) break;
    wait = 2; /* the rest of the frame follows immediately */
  }
  return got;
}

static void reply(const unsigned char *p, size_t n, int with_crc, const unsigned char *echo, size_t elen)
{
  /* Room for the largest echo (a request read into req[512]), the largest slave reply (run_rtu's
   * resp holds 512) and its CRC. Clamp both anyway so the driver can never overrun its own buffer. */
  unsigned char out[512 + 512 + 2];
  size_t o = 0;
  if (elen > 512) elen = 512;
  if (n > 512) n = 512;
  if (echo && elen) {
    memcpy(out, echo, elen);
    o = elen;
  }
  memcpy(out + o, p, n);
  o += n;
  if (with_crc) {
    crc16(p, n, out + o);
    o += 2;
  }
  write_all(master_fd, out, o);
}

static void op_reply(int with_crc, int echo)
{
  unsigned char req[512], len;
  const unsigned char *p;
  size_t rlen = read_request(req, sizeof(req));
  if (!next(&len)) return;
  size_t n = take(&p, len);
  reply(p, n, with_crc, echo ? req : NULL, rlen);
}

/* --- mbusd lifecycle --- */

struct dargs {
  int argc;
  char **argv;
};

static void *run_daemon(void *arg)
{
  struct dargs *a = arg;
  sigset_t s;
  sigemptyset(&s);
  sigaddset(&s, SIGTERM);
  pthread_sigmask(SIG_UNBLOCK, &s, NULL);
  exit(mbusd_main(a->argc, a->argv));
}

/* Build mbusd's command line from the options byte. */
static int opts_to_argv(unsigned char o, const char *tty, char **argv, char store[][16])
{
  static const int waits[4] = {5, 10, 20, 50};
  int argc = 0;
  respwait_ms = waits[(o >> 4) & 3];
  argv[argc++] = "mbusd";
  argv[argc++] = "-d";               /* no fork */
  argv[argc++] = "-L";
  argv[argc++] = "-";                /* no log file */
  argv[argc++] = "-v";
  argv[argc++] = verbose ? "9" : "0"; /* MBUSD_DRIVER_VERBOSE=1: mbusd's debug log, for triage */
  argv[argc++] = "-p";
  argv[argc++] = (char *)tty;
  argv[argc++] = "-s";
  argv[argc++] = "115200";
  argv[argc++] = "-A";
  argv[argc++] = "127.0.0.1";
  argv[argc++] = "-P";
  argv[argc++] = "0";                /* ephemeral port: parallel fuzz workers don't collide */
  argv[argc++] = "-R";
  argv[argc++] = "1";
  argv[argc++] = "-W";
  snprintf(store[0], 16, "%d", respwait_ms);
  argv[argc++] = store[0];
  argv[argc++] = "-N";
  snprintf(store[1], 16, "%d", (o >> 2) & 3);
  argv[argc++] = store[1];
  argv[argc++] = "-T";
  argv[argc++] = (o & 0x40) ? "1" : "0";
  argv[argc++] = "-C";
  argv[argc++] = (o & 0x80) ? "1" : "4";
  if (o & 1) argv[argc++] = "-e";    /* discard local echo */
  if (o & 2) argv[argc++] = "-b";    /* reply on broadcast */
  argv[argc] = NULL;
  return argc;
}

static void run_session(void)
{
  unsigned char b;
  while (next(&b)) {
    int k = (b >> 3) & 3, flag = b >> 5;
    const unsigned char *p;
    unsigned char n, unit, fc;
    switch (b & 7) {
      case 0: op_open(k); break;
      case 1:
        if (!next(&n)) return;
        {
          size_t got = take(&p, n);
          op_send(k, p, got);
        }
        break;
      case 2: op_close(k, flag & 1); break;
      case 3: op_reply(0, 0); break;
      case 4: op_reply(1, 0); break;
      case 5: op_reply(1, 1); break;
      case 6: op_drain(respwait_ms + 20); break;
      case 7:
        if (!next(&unit) || !next(&fc) || !next(&n)) return;
        {
          size_t got = take(&p, n);
          op_frame(k, unit, fc, p, got);
        }
        break;
    }
  }
}

static void run_rtu(void)
{
  unsigned char flags, unit, fc, n, len;
  const unsigned char *p;
  if (!next(&flags) || !next(&unit) || !next(&fc) || !next(&n)) return;
  size_t dn = take(&p, n);
  op_open(0);
  op_frame(0, unit, fc, p, dn);
  for (int round = 0; round < ((flags & 4) ? 2 : 1); round++) {
    unsigned char req[512], resp[512];
    size_t rlen = read_request(req, sizeof(req)), o = 0;
    size_t save = inpos;
    while (next(&len) && o < 512) {
      size_t c = take(&p, len);
      if (c > 512 - o) c = 512 - o;
      memcpy(resp + o, p, c);
      o += c;
    }
    reply(resp, o, flags & 2, (flags & 1) ? req : NULL, rlen);
    if (round == 0) inpos = save; /* a retry gets the same answer */
  }
  op_drain(respwait_ms + 20);
}

int main(int argc, char **argv)
{
  static unsigned char buf[MAXIN];
  if (argc < 2) {
    fprintf(stderr, "usage: %s <input file>\n", argv[0]);
    return 2;
  }
  FILE *f = fopen(argv[1], "rb");
  if (!f) {
    perror(argv[1]);
    return 2;
  }
  inlen = fread(buf, 1, sizeof(buf), f);
  fclose(f);
  in = buf;
  inpos = 0;

  unsigned char opts = 0;
  next(&opts);
  verbose = getenv("MBUSD_DRIVER_VERBOSE") != NULL;

  int slave_fd;
  char ttyname_buf[128];
  if (openpty(&master_fd, &slave_fd, ttyname_buf, NULL, NULL) != 0) {
    perror("openpty");
    return 2;
  }
  /* raw on the master side too, so the slave's bytes reach us unchanged */
  struct termios t;
  if (tcgetattr(master_fd, &t) == 0) {
    cfmakeraw(&t);
    tcsetattr(master_fd, TCSANOW, &t);
  }

  static char *dargv[40];
  static char store[2][16];
  static struct dargs da;
  da.argc = opts_to_argv(opts, ttyname_buf, dargv, store);
  da.argv = dargv;

  /* SIGTERM goes to the mbusd thread only (it unblocks it), so its select() is interrupted. */
  sigset_t s;
  sigemptyset(&s);
  sigaddset(&s, SIGTERM);
  pthread_sigmask(SIG_BLOCK, &s, NULL);
  if (pthread_create(&daemon_thread, NULL, run_daemon, &da) != 0) return 2;

  /* conn_init() opens the tty, then the listening socket */
  while (__atomic_load_n(&server_sd, __ATOMIC_SEQ_CST) < 0) usleep(200);
  struct sockaddr_in a;
  socklen_t al = sizeof(a);
  if (getsockname(__atomic_load_n(&server_sd, __ATOMIC_SEQ_CST), (struct sockaddr *)&a, &al) != 0)
    return 2;
  port = ntohs(a.sin_port);

#ifdef MBUSD_MODE_RTU
  run_rtu();
#else
  run_session();
  op_drain(respwait_ms + 20);
#endif

  /* Shut mbusd down through its own SIGTERM path (sig_handler -> sig_exec -> exit(0)).
     Repeat: a signal landing between conn_loop()'s sig_flag check and select() is only
     seen on the next loop iteration. */
  for (;;) {
    pthread_kill(daemon_thread, SIGTERM);
    usleep(1000);
  }
}
