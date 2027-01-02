// Speaks the SSL VPN of a FortiGate with libopenconnect, and changes nothing on the machine.
//
// Standard input is a socket to the program that started this one, standard output takes and gives whole packets.
// A message is a line: a word, and a value in which everything that is not plain is written as %xx.
// It runs as an ordinary user and refuses to run as root, because it reads what strangers send. It needs no network:
// every connection is opened by the program that started this one, and handed over. Nor does it need files: once it is
// ready it can open none, and on Linux the system refuses everything that is not about what it has by then.

#include <config.h>

#include "openconnect-internal.h"

#include <ctype.h>
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#endif
#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#endif

#define CONTROL 0
#define PACKETS 1
#define LONGEST (256 * 1024)
#define MOST_ADDRESSES 8
#define MOST_TRUSTED 16
#define MOST_BODY (1024 * 1024)
// Far more than a sign-in needs. A server that sends in circles, or without an end, gets no further.
#define MOST_REQUESTS 30
#define MOST_HEARD (8 * 1024 * 1024)
#define MOST_NETWORKS 4096
#define MOST_NAMES 64
#define MOST_HANDED 4
// A server that says nothing for twice as long is gone.
#define AT_LEAST_ONCE_IN 8
#define FIRST_PAUSE 2
#define PATIENCE (30 * 24 * 3600)
// The port that a FortiGate has as saml-redirect-port when nobody changed it.
#define BROWSER_PORT 8020
#define LONGEST_REQUEST 8192
#define LONGEST_TICKET 512

struct place {
  char *text;
  size_t length;
};

static struct {
  char *server, *port, *path, *mtu, *user, *certificate, *key, *passphrase;
  char *addresses[MOST_ADDRESSES];
  int count;
  char *trusted[MOST_TRUSTED];
  int trusts;
  int browser;
} wanted;

static struct openconnect_info *vpn;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t writing = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t heard = PTHREAD_COND_INITIALIZER;
static char *answer, *password;
static int answered, pipe_end = -1;
// A socket that nobody else knows, for whatever is to become a connection or a file.
static int nowhere = -1;
// What was handed over, in the order in which it came.
static int handed[MOST_HANDED], hands;
// A connection that came, or that there is none: -1 while nobody said so, and -2 then.
static int connection = -1, goodbye = -1, browsers = -1;
static atomic_int stopping;
static atomic_int renewing;

static struct place body, settings;
static int last_answer, signed_out, sent, device_check, up, forms, codes, told_again, reached, refused_certificate, elsewhere;
static int browser_page, requests;
static size_t heard_bytes;
static const char *ended;
static char detail[256];
static const char *last_error = "";
static const char *file_text;
static int file_place = -1;
#ifndef __APPLE__
static X509_STORE *authorities;
#endif

static void wipe(char **text) {
  if (*text) {
    OPENSSL_cleanse(*text, strlen(*text));
    free(*text);
    *text = NULL;
  }
}

static void send_all(const char *data, size_t length) {
  while (length > 0) {
    ssize_t sent = send(CONTROL, data, length, 0);
    if (sent < 0 && errno == EINTR)
      continue;
    if (sent <= 0)
      return;
    data += sent;
    length -= (size_t)sent;
  }
}

static void say(const char *word, const char *value) {
  static const char digits[] = "0123456789abcdef";
  size_t length = value ? strlen(value) : 0;
  if (length > LONGEST)
    length = LONGEST;
  char *line = malloc(strlen(word) + 3 * length + 3);
  if (!line)
    return;
  char *at = stpcpy(line, word);
  if (value) {
    *at++ = ' ';
    for (size_t i = 0; i < length; i++) {
      unsigned char byte = (unsigned char)value[i];
      if (byte > 0x20 && byte < 0x7f && byte != '%') {
        *at++ = (char)byte;
      } else {
        *at++ = '%';
        *at++ = digits[byte >> 4];
        *at++ = digits[byte & 15];
      }
    }
  }
  *at++ = '\n';
  pthread_mutex_lock(&writing);
  send_all(line, (size_t)(at - line));
  pthread_mutex_unlock(&writing);
  OPENSSL_cleanse(line, (size_t)(at - line));
  free(line);
}

static void say_number(const char *word, long long value) {
  char text[32];
  snprintf(text, sizeof text, "%lld", value);
  say(word, text);
}

// The words for a log and for a reason are with the program that started this one. Nothing of a text goes there: what
// comes through here is the traffic of the user.
static void tell(const char *kind, int number) {
  char text[48];
  snprintf(text, sizeof text, "%s %d", kind, number);
  say("log", text);
}

static void tell_fault(const char *word) {
  static const char *before = "";
  // One that comes with every packet is said once.
  if (strcmp(word, before)) {
    char text[48];
    snprintf(text, sizeof text, "fault %s", word);
    say("log", text);
  }
  before = word;
}

// Which fault an error of the library is, by the beginning of its unchanging part.
static const char *fault_of(const char *format, const char *line) {
  static const struct {
    const char *begins, *word;
  } known[] = {
      {"SSL connection failure", "greeting"},
      {"SSL certificate authentication failed", "client-refused"},
      {"Read error on ", "line-broke"},
      {"Write error on ", "line-broke"},
      {"Detected dead peer", "silent"},
      {"Failed to parse HTTP response", "not-http"},
      {"Ignoring unknown HTTP", "not-http"},
      {"Got unexpected HTTP", "no-tunnel"},
      {"Received HTTP response", "no-tunnel"},
      {"Error reading HTTP", "answer-broke"},
      {"Error fetching ", "answer-broke"},
      {"Error in chunked", "not-http"},
      {"Unexpected empty response", "empty"},
      {"Unexpected %d result", "refused-page"},
      {"Cannot follow redirection", "redirect"},
      {"Failed to parse redirected", "redirect"},
      {"Failed to parse Fortinet", "bad-settings"},
      {"Failed to find VPN options", "bad-settings"},
      {"Fortinet server is rejecting", "session-refused"},
      {"Cookie is no longer", "session-over"},
      {"Logout failed", "not-signed-out"},
      {"Server terminates", "server-ends"},
      {"Server rejected", "address-refused"},
      {"Reconnect failed", "no-way-back"},
      {"Failed to reconnect", "no-way-back"},
      {"PPP reconnect", "no-way-back"},
      {"PPP TLS connect", "no-way-back"},
      {"Establishing PPP", "no-tunnel"},
      {"Failed to establish PPP", "no-tunnel"},
      {"PPP ", "bad-tunnel"},
      {"HDLC ", "bad-tunnel"},
      {"Invalid PPP", "bad-tunnel"},
      {"Invalid encapsulation", "bad-tunnel"},
      {"Payload exceeds", "bad-tunnel"},
      {"Unexpected pre-PPP", "bad-tunnel"},
  };
  // The errors of OpenSSL come as a text of their own.
  if (!strncmp(format, "%s", 2))
    return strstr(line, "wrong version number") || strstr(line, "packet length too long") ? "not-tls"
           : strstr(line, " alert ")                                                     ? "tls-alert"
                                                                                         : "tls";
  for (size_t i = 0; i < sizeof known / sizeof *known; i++)
    if (!strncmp(format, known[i].begins, strlen(known[i].begins)))
      return known[i].word;
  return "other";
}

// Errors that are said already, or that say nothing about this server.
static int is_known_already(const char *format, const char *line) {
  return strstr(format, "split-DNS") || strstr(format, "tun-connect-without-reauth") ||
         strstr(format, "without reauthentication") || strstr(line, "TCP_NODELAY") ||
         !strncmp(format, "Failed to open HTTPS", 20);
}

static int page_in(const char *line) {
  static const char *const pages[] = {"/remote/login", "/remote/logincheck", "/remote/logout", "/remote/fortisslvpn",
                                      "/remote/sslvpn-tunnel", "/remote/saml", "/remote/hostcheck"};
  int found = 0;
  // The longer of two that begin alike comes later.
  for (size_t i = 0; i < sizeof pages / sizeof *pages; i++)
    if (strstr(line, pages[i]))
      found = (int)i + 1;
  return found;
}

static void end_with(const char *reason, const char *more) {
  if (!ended) {
    ended = reason;
    snprintf(detail, sizeof detail, "%s", more ? more : "");
  }
}

static int unwritten(char *text) {
  char *to = text;
  for (char *from = text; *from; from++) {
    if (*from == '%') {
      if (!isxdigit((unsigned char)from[1]) || !isxdigit((unsigned char)from[2]))
        return -1;
      *to = (char)unhex(from + 1);
      if (!*to++)
        return -1;
      from += 2;
    } else {
      *to++ = *from;
    }
  }
  *to = 0;
  return 0;
}

static int next_line(char **line) {
  static char buffer[LONGEST];
  static size_t filled, used;
  OPENSSL_cleanse(buffer, used);
  memmove(buffer, buffer + used, filled - used);
  filled -= used;
  used = 0;
  for (;;) {
    char *end = memchr(buffer, '\n', filled);
    if (end) {
      *end = 0;
      *line = buffer;
      used = (size_t)(end - buffer) + 1;
      return 1;
    }
    if (filled == sizeof buffer)
      return 0;
    struct iovec part = {buffer + filled, sizeof buffer - filled};
    union {
      struct cmsghdr header;
      char room[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct msghdr message = {.msg_iov = &part,
                             .msg_iovlen = 1,
                             .msg_control = control.room,
                             .msg_controllen = sizeof control.room};
    ssize_t got = recvmsg(CONTROL, &message, 0);
    if (got < 0 && errno == EINTR)
      continue;
    if (got <= 0)
      return 0;
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS) {
      int one;
      memcpy(&one, CMSG_DATA(header), sizeof one);
      fcntl(one, F_SETFD, FD_CLOEXEC);
      if (hands < MOST_HANDED)
        handed[hands++] = one;
      else
        close(one);
    }
    filled += (size_t)got;
  }
}

static int split_line(char *line, char **value) {
  *value = strchr(line, ' ');
  if (*value)
    *(*value)++ = 0;
  else
    *value = line + strlen(line);
  return unwritten(*value);
}

static int read_wishes(void) {
  char *line, *value;
  struct {
    const char *word;
    char **place;
  } known[] = {
      {"server", &wanted.server},           {"port", &wanted.port},
      {"path", &wanted.path},               {"user", &wanted.user},
      {"mtu", &wanted.mtu},
      {"certificate", &wanted.certificate}, {"key", &wanted.key},
      {"passphrase", &wanted.passphrase},
  };
  while (next_line(&line)) {
    if (split_line(line, &value))
      return -1;
    if (!strcmp(line, "start"))
      return wanted.server && wanted.port && wanted.count && (wanted.user || wanted.browser) ? 0 : -1;
    if (!strcmp(line, "browser")) {
      wanted.browser = 1;
      continue;
    }
    if (!strcmp(line, "address")) {
      if (wanted.count == MOST_ADDRESSES)
        return -1;
      wanted.addresses[wanted.count++] = strdup(value);
      continue;
    }
    if (!strcmp(line, "trusted")) {
      if (wanted.trusts == MOST_TRUSTED)
        return -1;
      wanted.trusted[wanted.trusts++] = strdup(value);
      continue;
    }
    size_t at = 0;
    while (at < sizeof known / sizeof *known && strcmp(line, known[at].word))
      at++;
    if (at == sizeof known / sizeof *known || *known[at].place)
      return -1;
    *known[at].place = strdup(value);
  }
  return -1;
}

static void command(char byte) {
  if (pipe_end >= 0)
    while (write(pipe_end, &byte, 1) < 0 && errno == EINTR) {
    }
}

static int take_hand(void) {
  int first = hands ? handed[0] : -2;
  if (hands)
    memmove(handed, handed + 1, (size_t)--hands * sizeof *handed);
  return first;
}

static void *listen_control(void *nothing) {
  char *line, *value;
  while (next_line(&line)) {
    if (split_line(line, &value))
      break;
    if (!strcmp(line, "stop")) {
      pthread_mutex_lock(&lock);
      stopping = 1;
      pthread_cond_signal(&heard);
      pthread_mutex_unlock(&lock);
      vpn->verbose = PRG_INFO;
      command(OC_CMD_CANCEL);
      // Whoever started this one ends it when signing out takes too long.
      continue;
    }
    if (!strcmp(line, "renew")) {
      renewing = 1;
      command(OC_CMD_PAUSE);
      continue;
    }
    pthread_mutex_lock(&lock);
    if (!strcmp(line, "answer")) {
      wipe(&answer);
      answer = strdup(value);
      answered = 1;
    } else if (!strcmp(line, "connection")) {
      connection = take_hand();
    } else if (!strcmp(line, "goodbye")) {
      goodbye = take_hand();
    } else if (!strcmp(line, "listener")) {
      browsers = take_hand();
      if (browsers < 0)
        end_with("port", NULL);
    }
    pthread_cond_signal(&heard);
    pthread_mutex_unlock(&lock);
  }
  // Nobody is there any more who could hand over a connection.
  _exit(0);
  return nothing;
}

// The answer to a question, or nothing when somebody wants to stop.
static char *ask(const char *word, const char *value) {
  pthread_mutex_lock(&lock);
  wipe(&answer);
  answered = 0;
  pthread_mutex_unlock(&lock);
  say(word, value);
  pthread_mutex_lock(&lock);
  while (!answered && !stopping)
    pthread_cond_wait(&heard, &lock);
  char *given = answered ? answer : NULL;
  answer = NULL;
  answered = 0;
  pthread_mutex_unlock(&lock);
  return given;
}

static int wait_for(int *place) {
  pthread_mutex_lock(&lock);
  while (*place == -1 && (!stopping || place == &goodbye))
    pthread_cond_wait(&heard, &lock);
  int given = *place;
  *place = -1;
  pthread_mutex_unlock(&lock);
  return given;
}

static int new_connection(void) {
  if (stopping) {
    // Only for signing out, and not for trying to connect again.
    int leaving = reached && vpn->quit_reason && !vpn->got_cancel_cmd;
    int given = leaving ? wait_for(&goodbye) : -1;
    if (leaving)
      goodbye = -2;
    return given;
  }
  if (up && !told_again) {
    told_again = 1;
    say("again", NULL);
  }
  connection = -1;
  say("connect", NULL);
  return wait_for(&connection);
}

// These two take the place of those of the system for the library. What it calls a socket is only a place, and to
// connect it is to put a connection there that somebody else opened.
int socket(int family, int type, int protocol) {
  if (family != AF_INET && family != AF_INET6) {
    errno = EACCES;
    return -1;
  }
  return dup(nowhere);
}

int connect(int place, const struct sockaddr *address, socklen_t length) {
  int given = new_connection();
  if (given < 0 || dup2(given, place) < 0) {
    if (given >= 0)
      close(given);
    errno = ECONNREFUSED;
    return -1;
  }
  close(given);
  fcntl(place, F_SETFD, FD_CLOEXEC);
  fcntl(place, F_SETFL, O_NONBLOCK);
  return 0;
}

// The library reads certificates from files only. These two take the place of those of the system, and give it what is
// in memory. Everything else is not there.
int open(const char *name, int how, ...) {
  file_text = !strcmp(name, "certificate") ? wanted.certificate : !strcmp(name, "key") ? wanted.key : NULL;
  if (!file_text) {
    errno = ENOENT;
    return -1;
  }
  return file_place = dup(nowhere);
}

FILE *fdopen(int place, const char *how) {
  if (place != file_place || !file_text) {
    errno = EBADF;
    return NULL;
  }
  FILE *file = fmemopen((void *)(uintptr_t)file_text, strlen(file_text), "r");
  if (file) {
    close(place);
    file_place = -1;
  }
  return file;
}

static int look_up(void *nothing, const char *name, const char *service, const struct addrinfo *hints,
                   struct addrinfo **found) {
  struct addrinfo wish = *hints;
  struct addrinfo **end = found;
  *found = NULL;
  if (strcasecmp(name, wanted.server) || strcmp(service, wanted.port)) {
    elsewhere = 1;
    return EAI_NONAME;
  }
  wish.ai_flags |= AI_NUMERICHOST;
  for (int i = 0; i < wanted.count; i++) {
    if (!getaddrinfo(wanted.addresses[i], service, &wish, end))
      while (*end)
        end = &(*end)->ai_next;
  }
  return *found ? 0 : EAI_NONAME;
}

static void name_of(X509_NAME *name, char *text, int room) {
  int at = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
  unsigned char *plain = NULL;
  *text = 0;
  if (at >= 0 && ASN1_STRING_to_UTF8(&plain, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, at))) >= 0) {
    snprintf(text, (size_t)room, "%s", (char *)plain);
    OPENSSL_free(plain);
  } else {
    X509_NAME_oneline(name, text, room);
  }
}

static void show_certificate(X509 *certificate, const char *reason) {
  char text[256];
  struct tm until;
  name_of(X509_get_subject_name(certificate), text, sizeof text);
  say("subject", text);
  name_of(X509_get_issuer_name(certificate), text, sizeof text);
  say("issuer", text);
  if (ASN1_TIME_to_tm(X509_get0_notAfter(certificate), &until) && strftime(text, sizeof text, "%Y-%m-%d", &until))
    say("until", text);
  say("why", reason);
}

#ifdef __APPLE__
// Asks macOS, which knows the authorities of the user and of a company, and fetches a certificate between the server
// and its authority when the server forgets to send it.
static int system_trusts(char *why, size_t room) {
  struct oc_cert *chain = NULL;
  int count = openconnect_get_peer_cert_chain(vpn, &chain), fine = 0;
  CFMutableArrayRef list = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
  CFStringRef host = CFStringCreateWithCString(NULL, wanted.server, kCFStringEncodingUTF8);
  SecPolicyRef policy = host ? SecPolicyCreateSSL(true, host) : NULL;
  SecTrustRef trust = NULL;
  CFErrorRef error = NULL;
  snprintf(why, room, "macOS cannot read it");
  for (int i = 0; list && i < count; i++) {
    CFDataRef data = CFDataCreate(NULL, chain[i].der_data, chain[i].der_len);
    SecCertificateRef one = data ? SecCertificateCreateWithData(NULL, data) : NULL;
    if (one)
      CFArrayAppendValue(list, one);
    if (one)
      CFRelease(one);
    if (data)
      CFRelease(data);
  }
  // Without the first one, which is that of the server, another one would be judged.
  if (policy && count > 0 && CFArrayGetCount(list) == count && !SecTrustCreateWithCertificates(list, policy, &trust)) {
    fine = SecTrustEvaluateWithError(trust, &error);
    CFStringRef text = error ? CFErrorCopyDescription(error) : NULL;
    if (!text || !CFStringGetCString(text, why, (CFIndex)room, kCFStringEncodingUTF8))
      snprintf(why, room, "macOS does not trust it");
    if (text)
      CFRelease(text);
  }
  if (error)
    CFRelease(error);
  if (trust)
    CFRelease(trust);
  if (policy)
    CFRelease(policy);
  if (host)
    CFRelease(host);
  if (list)
    CFRelease(list);
  if (count > 0)
    openconnect_free_peer_cert_chain(vpn, chain);
  return fine;
}
#else
static void find_authorities(void) {
  static const char *const places[] = {
      "/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
      "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem"};
  authorities = X509_STORE_new();
  for (size_t i = 0; i < sizeof places / sizeof *places; i++)
    if (authorities && !access(places[i], R_OK) && X509_STORE_load_file(authorities, places[i]))
      return;
}

// The library would also take a certificate that is not meant for servers.
static int system_trusts(char *why, size_t room) {
  X509_STORE_CTX *check = X509_STORE_CTX_new();
  STACK_OF(X509) *chain = X509_STORE_CTX_get0_untrusted(vpn->cert_list_handle);
  int fine = 0;
  snprintf(why, room, "it cannot be read");
  if (authorities && check && vpn->peer_cert) {
    if (X509_STORE_CTX_init(check, authorities, vpn->peer_cert, chain) && X509_STORE_CTX_set_default(check, "ssl_server")) {
      X509_VERIFY_PARAM *rules = X509_STORE_CTX_get0_param(check);
      X509_VERIFY_PARAM_set_auth_level(rules, 2);
      if (X509_VERIFY_PARAM_set1_ip_asc(rules, wanted.server) || X509_VERIFY_PARAM_set1_host(rules, wanted.server, 0)) {
        fine = X509_verify_cert(check) == 1;
        snprintf(why, room, "%s", X509_verify_cert_error_string(X509_STORE_CTX_get_error(check)));
      }
    }
  }
  X509_STORE_CTX_free(check);
  ERR_clear_error();
  return fine;
}
#endif

// The library judges nothing by itself, so this is asked about every certificate.
static int check_certificate(void *nothing, const char *reason) {
  unsigned char *der = NULL, digest[EVP_MAX_MD_SIZE];
  char fingerprint[2 * EVP_MAX_MD_SIZE + 1] = "";
  unsigned int size = 0;
  int length = openconnect_get_peer_cert_DER(vpn, &der);
  refused_certificate = 1;
  if (length <= 0 || !EVP_Digest(der, (size_t)length, digest, &size, EVP_sha256(), NULL)) {
    end_with("failed", "no-certificate");
  } else {
    for (unsigned int i = 0; i < size; i++)
      snprintf(fingerprint + 2 * i, 3, "%02x", digest[i]);
    for (int i = 0; i < wanted.trusts; i++)
      if (!strcmp(wanted.trusted[i], fingerprint))
        refused_certificate = 0;
    if (!refused_certificate && X509_cmp_current_time(X509_get0_notAfter(vpn->peer_cert)) < 0)
      tell("certificate", 2);
  }
  static char answer_of_system[256];
  if (refused_certificate && *fingerprint) {
    refused_certificate = !system_trusts(answer_of_system, sizeof answer_of_system);
    reason = answer_of_system;
  }
  tell("certificate", !refused_certificate);
  if (refused_certificate && *fingerprint) {
    const unsigned char *at = der;
    X509 *certificate = d2i_X509(NULL, &at, length);
    if (certificate)
      show_certificate(certificate, reason);
    X509_free(certificate);
    end_with("certificate", fingerprint);
  }
  free(der);
  return refused_certificate ? -EINVAL : 0;
}

static int says(const char *text) { return body.text && strstr(body.text, text); }

static void forget_body(void) {
  // The settings of the tunnel are read again when it stands.
  if (says("<sslvpn-tunnel")) {
    free(settings.text);
    settings = body;
    body.text = NULL;
    body.length = 0;
    return;
  }
  if (body.text)
    OPENSSL_cleanse(body.text, body.length);
  free(body.text);
  body.text = NULL;
  body.length = 0;
}

static void keep_line(const char *line) {
  size_t length = strlen(line);
  if (body.length + length + 2 > MOST_BODY)
    return;
  char *more = realloc(body.text, body.length + length + 2);
  if (!more)
    return;
  memcpy(more + body.length, line, length);
  strcpy(more + body.length + length, "\n");
  body.text = more;
  body.length += length + 1;
}

// Ends what the library is doing with a server that would keep it busy for ever.
static void enough(const char *why) {
  if (!ended) {
    end_with("failed", why);
    command(OC_CMD_CANCEL);
    // While more keeps coming, the library does not look for a command.
    if (vpn->ssl_fd >= 0)
      shutdown(vpn->ssl_fd, SHUT_RDWR);
  }
}

static void __attribute__((format(printf, 3, 4))) progress(void *nothing, int level, const char *format, ...) {
  char *line = NULL;
  va_list parts;
  va_start(parts, format);
  int length = vasprintf(&line, format, parts);
  va_end(parts);
  if (length < 0)
    return;
  if (!strncmp(format, "Logout successful", 17))
    signed_out = 1;
  // Its page to sign in names every message and place that it has, also when a password was wrong. So only its short
  // answers count, which begin with ret=, and where it really sends us.
  int answer = level == PRG_DEBUG && !strncmp(line, "< ret=", 6);
  int request = level == PRG_INFO && !strncmp(format, "%s https://", 11);
  if (sent && (answer || request) && strstr(line, "/remote/hostcheck"))
    device_check = 1;
  if (request && strstr(line, "/remote/saml"))
    browser_page = 1;
  int dump = !strcmp(format, "%c %s\n");
  if (!stopping) {
    requests += request;
    heard_bytes += (size_t)length;
    if (requests > MOST_REQUESTS)
      enough("circles");
    else if (heard_bytes > MOST_HEARD)
      enough("endless");
  }
  if (dump) {
    if (level == PRG_DEBUG && line[0] == '<')
      keep_line(line + 2);
    else if (level == PRG_DEBUG)
      forget_body();
  } else if (level == PRG_ERR && !is_known_already(format, line)) {
    last_error = fault_of(format, line);
    tell_fault(last_error);
  } else if (request) {
    tell("request", page_in(line));
  } else if (level == PRG_INFO && !strncmp(format, "Got HTTP response: ", 19)) {
    const char *number = strchr(line + 19, ' ');
    last_answer = number ? atoi(number) : 0;
    tell("answer", last_answer);
  } else if (level == PRG_INFO && !strncmp(format, "Connected to HTTPS on ", 22)) {
    tell("encrypted", strstr(line, "TLSv1.3") ? 13 : 12);
  } else if (level == PRG_INFO && !strncmp(format, "Logout successful", 17)) {
    tell("signed-out", 1);
  }
  OPENSSL_cleanse(line, (size_t)length);
  free(line);
}

// The word with which the server says why, such as sslvpn_login_permission_denied.
static void word_after(const char *mark, char *word, size_t room) {
  const char *at = body.text && !strncmp(body.text, "ret=", 4) ? strstr(body.text, mark) : NULL;
  size_t length = 0;
  if (at) {
    at += strlen(mark);
    while (length + 1 < room && (isalnum((unsigned char)at[length]) || at[length] == '_' || at[length] == '-'))
      length++;
    memcpy(word, at, length);
  }
  word[length] = 0;
}

static void explain_refusal(int after_code) {
  char word[64];
  word_after("err=", word, sizeof word);
  if (device_check)
    end_with("device-check", word);
  else
    end_with(after_code ? "code-refused" : "refused", word);
}

// After a code the library shows its old form again, also when the server ended the sign-in. Only a new question of the
// server is one: a code that goes out without it is a guess.
static int asks_for_another(void) {
  return last_answer == 401 || (body.text && !strncmp(body.text, "ret=", 4) && says(",tokeninfo="));
}

static int fill_form(void *nothing, struct oc_auth_form *form) {
  // The library would go on for ever. Each secret is sent once: a server locks accounts that try again.
  if (form->auth_id && !strncmp(form->auth_id, "openssl_", 8)) {
    end_with("client-certificate", NULL);
    return OC_FORM_RESULT_CANCELLED;
  }
  int first = forms++ == 0;
  int second_step = form->auth_id && strcmp(form->auth_id, "_login");
  if (!first && !body.text && (codes ? !last_answer : !form->message)) {
    // No answer came at all. Whether the server took what was sent is not known.
    end_with("failed", last_error);
    return OC_FORM_RESULT_CANCELLED;
  }
  if (!first && (codes ? !asks_for_another() : !second_step)) {
    explain_refusal(codes > 0);
    return OC_FORM_RESULT_CANCELLED;
  }
  // Many servers offer both on one page. The user has chosen the password, so it only matters whether there is a form.
  if (first && says("saml") && !says("logincheck") && !says("credential")) {
    end_with("browser-only", NULL);
    return OC_FORM_RESULT_CANCELLED;
  }
  for (struct oc_form_opt *option = form->opts; option; option = option->next) {
    if (option->type == OC_FORM_OPT_HIDDEN)
      continue;
    if (first && !strcmp(option->name, "username")) {
      openconnect_set_option_value(option, wanted.user ? wanted.user : "");
    } else if (first && !strcmp(option->name, "credential")) {
      password = ask("password", wanted.user);
      if (!password) {
        end_with("stopped", NULL);
        return OC_FORM_RESULT_CANCELLED;
      }
      openconnect_set_option_value(option, password);
    } else if (option->type == OC_FORM_OPT_PASSWORD || option->type == OC_FORM_OPT_TOKEN) {
      say("phone", says("ftm_push") ? "yes" : "no");
      char *code = ask("code", form->message);
      if (!code) {
        end_with("stopped", NULL);
        return OC_FORM_RESULT_CANCELLED;
      }
      codes++;
      openconnect_set_option_value(option, code);
      wipe(&code);
    }
  }
  forget_body();
  // The library does not tell of every answer, so an old one must not count for the next.
  last_answer = 0;
  // On an old connection the library sends a request again when no answer came. On a new one it does not.
  openconnect_close_https(vpn, 0);
  sent = 1;
  say("sent", NULL);
  return OC_FORM_RESULT_OK;
}

static int cookie_is_there(void) {
  for (struct oc_vpn_option *cookie = vpn->cookies; cookie; cookie = cookie->next) {
    if (!strcmp(cookie->option, "SVPNCOOKIE") && *cookie->value) {
      wipe(&vpn->cookie);
      return asprintf(&vpn->cookie, "SVPNCOOKIE=%s", cookie->value) > 0;
    }
  }
  return 0;
}

static int same_word(const char *text, size_t length, const char *word) {
  return length == strlen(word) && !strncasecmp(text, word, length);
}

// The ticket in the only request that is taken: GET /?id=<ticket>, by the browser itself and not by a page.
static char *ticket_in(char *request) {
  static const char start[] = "GET /?id=", end[] = " HTTP/1.1\r\n";
  int hosts = 0;
  if (strncmp(request, start, sizeof start - 1))
    return NULL;
  char *ticket = request + sizeof start - 1;
  size_t length = strspn(ticket, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_.~=");
  if (!length || length > LONGEST_TICKET || strncmp(ticket + length, end, sizeof end - 1))
    return NULL;
  for (char *line = ticket + length + sizeof end - 1; strncmp(line, "\r\n", 2);) {
    char *next = strstr(line, "\r\n");
    char *colon = strchr(line, ':');
    if (!next || !colon || colon > next)
      return NULL;
    size_t name = (size_t)(colon - line);
    if (same_word(line, name, "origin"))
      return NULL;
    if (same_word(line, name, "host")) {
      char *value = colon + 1 + strspn(colon + 1, " ");
      size_t size = (size_t)(next - value);
      if (!same_word(value, size, "127.0.0.1:8020") && !same_word(value, size, "localhost:8020"))
        return NULL;
      hosts++;
    }
    line = next + 2;
  }
  return hosts == 1 ? strndup(ticket, length) : NULL;
}

static char *hear_browser(int stream) {
  static const char yes[] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\n"
                            "Connection: close\r\nContent-Length: 9\r\n\r\nSigned in";
  static const char no[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
  char request[LONGEST_REQUEST + 1];
  size_t length = 0;
  time_t until = time(NULL) + 3;
  char *ticket = NULL;
  request[0] = 0;
  while (!strstr(request, "\r\n\r\n")) {
    struct pollfd wait = {stream, POLLIN, 0};
    if (stopping || time(NULL) >= until || length == LONGEST_REQUEST)
      return NULL;
    if (poll(&wait, 1, 100) <= 0)
      continue;
    ssize_t got = recv(stream, request + length, LONGEST_REQUEST - length, MSG_DONTWAIT);
    if (got <= 0)
      return NULL;
    length += (size_t)got;
    request[length] = 0;
    if (strlen(request) != length)
      return NULL;
  }
  ticket = ticket_in(request);
  OPENSSL_cleanse(request, sizeof request);
  const char *answer = ticket ? yes : no;
  (void)!send(stream, answer, strlen(answer), MSG_DONTWAIT);
  return ticket;
}

// Waits for the browser to come back. Everybody on this machine can reach this place, so it is only open while the
// question stands, and closes after the one request that it waits for.
static char *wait_for_browser(void) {
  char *ticket = NULL;
  say("listen", NULL);
  int listener = wait_for(&browsers);
  if (listener < 0)
    return NULL;
  say("browser", NULL);
  while (!ticket && !stopping) {
    struct pollfd wait = {listener, POLLIN, 0};
    if (poll(&wait, 1, 200) <= 0)
      continue;
    int stream = accept(listener, NULL, NULL);
    if (stream >= 0) {
      ticket = hear_browser(stream);
      close(stream);
    }
  }
  close(listener);
  return ticket;
}

static int sign_in_with_browser(void) {
  char *reply = NULL;
  // The certificate first: nobody should sign in for nothing.
  if (openconnect_open_https(vpn))
    return -EIO;
  openconnect_close_https(vpn, 0);
  char *ticket = wait_for_browser();
  if (!ticket) {
    end_with("stopped", NULL);
    return -EINTR;
  }
  wipe(&vpn->urlpath);
  int length = asprintf(&vpn->urlpath, "remote/saml/auth_id?id=%s", ticket);
  wipe(&ticket);
  if (length < 0)
    return -ENOMEM;
  sent = 1;
  say("sent", NULL);
  int result = do_https_request(vpn, "GET", NULL, NULL, &reply, NULL, HTTP_NO_FLAGS);
  wipe(&reply);
  wipe(&vpn->urlpath);
  if (cookie_is_there())
    return 0;
  if (result >= 0 || result == -EPERM || result == -EOPNOTSUPP)
    explain_refusal(0);
  return -EPERM;
}

static void say_offer(void) {
  const struct oc_ip_info *offer = NULL;
  if (openconnect_get_ip_info(vpn, &offer, NULL, NULL) || !offer)
    return;
  say("offer", NULL);
  if (offer->addr)
    say("address", offer->addr);
  if (offer->addr6 || offer->netmask6)
    say("address", offer->addr6 ? offer->addr6 : offer->netmask6);
  // One more than fits, so that it is known that some were left out.
  int count = 0;
  for (struct oc_split_include *one = offer->split_includes; one && count <= MOST_NETWORKS; one = one->next, count++)
    say("network", one->route);
  count = 0;
  for (struct oc_split_include *one = offer->split_excludes; one && count <= MOST_NETWORKS; one = one->next, count++)
    say("except", one->route);
  for (int i = 0; i < 3; i++)
    if (offer->dns[i])
      say("dns", offer->dns[i]);
  if (offer->domain && *offer->domain)
    say("domains", offer->domain);
  // The library reads which names belong to which server for them, and forgets it.
  forget_body();
  xmlDocPtr document =
      settings.text ? xmlReadMemory(settings.text, (int)settings.length, NULL, NULL, XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_RECOVER | XML_PARSE_NONET)
                : NULL;
  xmlNode *root = document ? xmlDocGetRootElement(document) : NULL;
  count = 0;
  for (xmlNode *family = root ? root->children : NULL; family; family = family->next) {
    for (xmlNode *one = family->type == XML_ELEMENT_NODE ? family->children : NULL; one && count < MOST_NAMES; one = one->next) {
      if (!xmlnode_is_named(one, "split-dns"))
        continue;
      count++;
      char *names = (char *)xmlGetProp(one, (const xmlChar *)"domains");
      char *servers = NULL;
      for (char at = '1'; at <= '9'; at++) {
        char property[] = "dnsserver0";
        property[9] = at;
        char *server = (char *)xmlGetProp(one, (const xmlChar *)property);
        char *longer = NULL;
        if (server && *server && asprintf(&longer, "%s%s%s", servers ? servers : "", servers ? "," : "", server) > 0) {
          free(servers);
          servers = longer;
        }
        xmlFree(server);
      }
      if (names && *names && servers) {
        say("names", names);
        say("names-dns", servers);
      }
      xmlFree(names);
      free(servers);
    }
  }
  xmlFreeDoc(document);
  free(settings.text);
  settings.text = NULL;
  say_number("mtu", offer->mtu);
}

static void connected(void *nothing) {
  if (openconnect_setup_tun_fd(vpn, PACKETS))
    return;
  vpn->dump_http_traffic = 0;
  say_offer();
  up = 1;
  told_again = 0;
  say("up", NULL);
}

static void connected_again(void *nothing) {
  told_again = 0;
  say("up", NULL);
}

static void forget_files(void) {
  wipe(&wanted.certificate);
  wipe(&wanted.key);
}

static int use_client_certificate(void) {
  if (!wanted.certificate)
    return 0;
  if (openconnect_set_client_cert(vpn, "certificate", wanted.key ? "key" : "certificate"))
    return -1;
  return wanted.passphrase ? openconnect_set_key_password(vpn, wanted.passphrase) : 0;
}

// The library ends the inner protocol first. When the server hangs up on that, it wants to connect again, trips over
// being stopped, and does not sign out. The server would keep the session.
static void sign_out(void) {
  if (stopping && reached && !signed_out && goodbye != -2) {
    vpn->got_cancel_cmd = 0;
    vpn->got_pause_cmd = 0;
    if (!vpn->quit_reason)
      vpn->quit_reason = "Aborted by caller";
    fortinet_bye(vpn, vpn->quit_reason);
  }
}

static int connect_vpn(void) {
  int result;
  if (wanted.browser) {
    result = sign_in_with_browser();
  } else {
    result = openconnect_obtain_cookie(vpn);
  }
  forget_files();
  wipe(&password);
  wipe(&wanted.passphrase);
  if (result)
    return result;
  forget_body();
  reached = 1;
  say("signed-in", NULL);
  result = openconnect_make_cstp_connection(vpn);
  if (result)
    return result;
  // From here on the traffic of the user comes through, and the library writes out packets that it does not expect. So
  // it is not asked about anything any more, also not about errors, until it signs out.
  openconnect_set_loglevel(vpn, PRG_ERR - 1);
  for (;;) {
    result = openconnect_mainloop(vpn, PATIENCE, FIRST_PAUSE);
    if (result || stopping)
      return result;
    if (!atomic_exchange(&renewing, 0))
      sleep(1);
  }
}

static void explain(int result) {
  // Its reason can come from the server, so only what is known by its words counts.
  const char *quit = vpn->quit_reason ? fault_of(vpn->quit_reason, "") : last_error;
  if (!strcmp(quit, "other"))
    quit = last_error;
  if (stopping)
    end_with("stopped", NULL);
  if (refused_certificate)
    return;
  if (elsewhere)
    end_with(browser_page && !wanted.browser ? "browser-only" : "elsewhere", NULL);
  if (!up && device_check)
    end_with("device-check", NULL);
  if (up)
    end_with(result == -EPERM ? "expired" : "closed", quit);
  else if (reached && vpn->quit_reason && !strncmp(vpn->quit_reason, "Received HTTP response", 22))
    end_with("no-tunnel", NULL);
  else if (reached)
    end_with(result == -EPERM ? "no-tunnel" : "failed", quit);
  else
    end_with(vpn->ssl_fd < 0 && !vpn->peer_addr ? "no-server" : "failed", last_error);
}

#ifdef HOSTILE
#include "hostile.c"
#endif

static int number(const char *text, int digits) {
  int value = 0;
  while (digits--)
    value = value << 4 | (isdigit((unsigned char)*text) ? *text - '0' : *text - 'a' + 10), text++;
  return value;
}

// Puts on what the system refuses from here on. It comes from the program that started this one, before anything of a
// server is read.
static int filter(const char *text) {
#ifdef __linux__
  size_t length = strlen(text);
  struct sock_filter *parts = calloc(length / 16, sizeof *parts);
  if (!parts || !length || length % 16 || length / 16 > BPF_MAXINSNS || strspn(text, "0123456789abcdef") != length)
    return -1;
  for (size_t i = 0; i < length / 16; i++, text += 16)
    parts[i] = (struct sock_filter){(unsigned short)number(text, 4), (unsigned char)number(text + 4, 2),
                                    (unsigned char)number(text + 6, 2),
                                    (unsigned)number(text + 8, 4) << 16 | (unsigned)number(text + 12, 4)};
  struct sock_fprog all = {(unsigned short)(length / 16), parts};
  int result = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &all);
  free(parts);
  return result;
#else
  (void)text;
  return -1;
#endif
}

static int close_the_door(void) {
  char *line, *value;
  int filters = 0;
  while (next_line(&line)) {
    if (split_line(line, &value))
      return -1;
    if (!strcmp(line, "close"))
#ifdef __linux__
      return filters ? 0 : -1;
#else
      return 0;
#endif
#ifdef HOSTILE
    if (strstr(HOSTILE, "careless")) {
      filters++;
      continue;
    }
#endif
    if (strcmp(line, "filter") || filter(value))
      return -1;
    filters++;
  }
  return -1;
}

int main(void) {
  struct rlimit none = {0, 0};
  struct stat what;
  pthread_t listener;
  if (fstat(CONTROL, &what) || !S_ISSOCK(what.st_mode) || fstat(PACKETS, &what) || !S_ISSOCK(what.st_mode)) {
    fprintf(stderr, "tunnelrow-openconnect belongs to tunnelrow and does nothing by itself.\nopenconnect %s\n",
            openconnect_get_version());
    return 2;
  }
  setrlimit(RLIMIT_CORE, &none);
#ifdef __linux__
  prctl(PR_SET_DUMPABLE, 0);
#endif
  signal(SIGPIPE, SIG_IGN);
  signal(SIGINT, SIG_IGN);
  signal(SIGHUP, SIG_IGN);
  signal(SIGTERM, SIG_IGN);
  if (geteuid() == 0) {
    say("ended", "root");
    return 2;
  }
  // Everything that looks at the machine comes first.
  openconnect_init_ssl();
#ifndef __APPLE__
  find_authorities();
#endif
  vpn = openconnect_vpninfo_new("tunnelrow", check_certificate, NULL, fill_form, progress, NULL);
  if (vpn)
    pipe_end = openconnect_setup_cmd_pipe(vpn);
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair))
    return 2;
  nowhere = pair[0];
  close(pair[1]);
  if (close_the_door()) {
    say("ended", "cage");
    return 2;
  }
  // Now it may hear secrets.
  say("ready", NULL);
#ifdef HOSTILE
  if (strstr(HOSTILE, "tries")) {
    be_hostile();
    return 0;
  }
#endif
  if (read_wishes()) {
    say("ended", "wishes");
    return 2;
  }
  if (!vpn || openconnect_set_protocol(vpn, "fortinet") || openconnect_set_hostname(vpn, wanted.server))
    return 2;
  vpn->port = (int)strtol(wanted.port, NULL, 10);
  openconnect_set_loglevel(vpn, PRG_DEBUG);
  vpn->dump_http_traffic = 1;
  openconnect_disable_dtls(vpn);
  openconnect_set_dpd(vpn, AT_LEAST_ONCE_IN);
  openconnect_override_getaddrinfo(vpn, look_up);
  openconnect_set_setup_tun_handler(vpn, connected);
  openconnect_set_reconnected_handler(vpn, connected_again);
  if (wanted.path && *wanted.path)
    openconnect_set_urlpath(vpn, wanted.path);
  openconnect_set_system_trust(vpn, 0);
  // What fits in one segment. The library would ask the system, which knows a smaller size after each time.
  if (wanted.mtu)
    openconnect_set_reqmtu(vpn, (int)strtol(wanted.mtu, NULL, 10));
  int result = -EINVAL;
  if (pipe_end < 0 || pthread_create(&listener, NULL, listen_control, NULL)) {
    end_with("failed", "no-thread");
  } else if (use_client_certificate()) {
    end_with("client-certificate", NULL);
  } else {
    result = connect_vpn();
  }
  forget_files();
  sign_out();
  explain(result);
  say("detail", detail);
  say("ended", ended);
  wipe(&vpn->cookie);
  return 0;
}
