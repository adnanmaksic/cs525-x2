/*
 * tlscheck - time a TLS connection, then decide for itself whether to trust
 *            the certificate chain the server sent.
 *
 * usage: tlscheck [-4 | -6] [-n trials] host[:port] ...
 *
 * For every trial of every target it resolves the host (getaddrinfo), opens a
 * TCP connection (connect) and runs the TLS handshake (SSL_connect), timing
 * each step on its own, and then closes the connection without ever sending a
 * request. After the last trial it prints the certificate chain and makes four
 * checks of its own, with OpenSSL's verification turned off:
 *
 *   dates  every certificate the server sent is valid right now
 *   name   the host matches one of the leaf's DNS names (the CN is ignored)
 *   links  each certificate's issuer is the next one's subject, and its
 *          signature checks with the next one's public key
 *   root   walking up from the leaf, some certificate is signed by a root in
 *          the system trust store
 *
 * OpenSSL's own verdict (SSL_get_verify_result) is printed next to ours.
 *
 * Exit status: 0 every target passed all four checks, 2 some target failed a
 * check, 1 a usage error or a target that could not be reached (1 wins over 2).
 */
#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "tlscheck needs OpenSSL 3.0 or newer"
#endif

#define DEFAULT_PORT "443"
#define TIMEOUT_SEC  10     /* give up on a connect or a silent server */
#define MAX_TRIALS   1000
#define NAME_LEN     1024   /* one distinguished name as text */
#define MSG_LEN      2048   /* the reason printed after ok or FAIL */

enum { EXIT_PASS = 0, EXIT_UNREACHABLE = 1, EXIT_CHECK_FAILED = 2 };

struct target {
    const char *arg;        /* as typed; used as the label */
    char host[256];
    char port[6];
};

/* What one trial measured. */
struct trial {
    double dns_ms, connect_ms, handshake_ms;
};

static const char *prog = "tlscheck";

static void usage(FILE *f)
{
    fprintf(f,
        "usage: %s [-4 | -6] [-n trials] host[:port] ...\n"
        "  -4           use IPv4 only\n"
        "  -6           use IPv6 only\n"
        "  -n trials    connect to each target this many times (default 1)\n"
        "  host[:port]  the port defaults to 443; write an IPv6 address as [address]:port\n"
        "exit status: 0 every target passed, 2 a check failed, 1 usage error or a target\n"
        "             could not be reached\n",
        prog);
}

static double now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

/* Append to a message, with "; " between the parts. */
static void addf(char *buf, size_t len, const char *fmt, ...)
{
    size_t used = strlen(buf);
    va_list ap;

    if (used > 0 && used + 3 < len) {
        strcpy(buf + used, "; ");
        used += 2;
    }
    if (used + 1 >= len)
        return;
    va_start(ap, fmt);
    vsnprintf(buf + used, len - used, fmt, ap);
    va_end(ap);
}

static int is_timeout(int e)
{
    return e == EAGAIN || e == EWOULDBLOCK || e == EINPROGRESS || e == ETIMEDOUT;
}

/* If host is an IP address, put its bytes in buf and return 4 or 16. */
static int ip_literal(const char *host, unsigned char *buf)
{
    if (inet_pton(AF_INET, host, buf) == 1)
        return 4;
    if (inet_pton(AF_INET6, host, buf) == 1)
        return 16;
    return 0;
}

/* "1.2.3.4:443" or "[2001:db8::1]:443" */
static void fmt_addr(const struct sockaddr *sa, socklen_t len, char *out, size_t outlen)
{
    char host[80], serv[8];

    if (getnameinfo(sa, len, host, sizeof host, serv, sizeof serv,
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0)
        snprintf(out, outlen, "?");
    else if (sa->sa_family == AF_INET6)
        snprintf(out, outlen, "[%s]:%s", host, serv);
    else
        snprintf(out, outlen, "%s:%s", host, serv);
}

/* Split host[:port] or [address]:port. Returns 0, or -1 after an error. */
static int parse_target(const char *arg, struct target *t)
{
    const char *host = arg, *port = NULL, *end;
    size_t hostlen, i;
    long p;

    t->arg = arg;
    if (strstr(arg, "://")) {
        fprintf(stderr, "%s: '%s': give a host name, not a URL\n", prog, arg);
        return -1;
    }
    if (arg[0] == '[') {
        end = strchr(arg, ']');
        if (!end) {
            fprintf(stderr, "%s: '%s': missing ']' after the IPv6 address\n", prog, arg);
            return -1;
        }
        host = arg + 1;
        hostlen = (size_t)(end - host);
        if (end[1] == ':')
            port = end + 2;
        else if (end[1] != '\0') {
            fprintf(stderr, "%s: '%s': expected ':port' after ']'\n", prog, arg);
            return -1;
        }
    } else {
        end = strchr(arg, ':');
        if (end && strchr(end + 1, ':')) {
            fprintf(stderr, "%s: '%s': too many ':'; write an IPv6 address as [address]:port\n",
                    prog, arg);
            return -1;
        }
        hostlen = end ? (size_t)(end - arg) : strlen(arg);
        if (end)
            port = end + 1;
        for (i = 0; i < hostlen; i++) {
            unsigned char c = (unsigned char)arg[i];
            if (!isalnum(c) && c != '-' && c != '.' && c != '_') {
                fprintf(stderr, "%s: '%s': '%c' cannot appear in a host name\n", prog, arg, c);
                return -1;
            }
        }
    }
    if (hostlen == 0) {
        fprintf(stderr, "%s: '%s': missing host name\n", prog, arg);
        return -1;
    }
    if (hostlen >= sizeof t->host) {
        fprintf(stderr, "%s: '%s': host name is too long\n", prog, arg);
        return -1;
    }
    memcpy(t->host, host, hostlen);
    t->host[hostlen] = '\0';

    if (!port) {
        strcpy(t->port, DEFAULT_PORT);
        return 0;
    }
    if (port[0] == '\0' || strlen(port) > 5 || strspn(port, "0123456789") != strlen(port)
        || (p = strtol(port, NULL, 10)) < 1 || p > 65535) {
        fprintf(stderr, "%s: '%s': the port must be a number from 1 to 65535\n", prog, arg);
        return -1;
    }
    snprintf(t->port, sizeof t->port, "%ld", p);
    return 0;
}

/* The key exchange group, such as X25519MLKEM768, x25519 or secp256r1. */
static const char *group_name(SSL *ssl, char *buf, size_t len)
{
    const char *name = NULL;
    EVP_PKEY *key = NULL;
    size_t n;
    int id;

#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    name = SSL_get0_group_name(ssl);
    if (name)
        return name;
#endif
    id = (int)SSL_get_negotiated_group(ssl);
    if (id > 0 && (name = SSL_group_to_name(ssl, id)) != NULL)
        return name;
    /* Older paths: ask the server's ephemeral key what group it is on. */
    if (SSL_get_peer_tmp_key(ssl, &key) == 1 && key) {
        if (EVP_PKEY_get_group_name(key, buf, len, &n) != 1)
            snprintf(buf, len, "%s", EVP_PKEY_get0_type_name(key));
        EVP_PKEY_free(key);
        return buf;
    }
    return "none";
}

/* Why SSL_connect failed, in words. */
static void tls_error(SSL *ssl, int ret, int saved_errno, char *buf, size_t len)
{
    unsigned long e = ERR_peek_last_error();
    const char *reason;

    switch (SSL_get_error(ssl, ret)) {
    case SSL_ERROR_SSL:
        reason = e ? ERR_reason_error_string(e) : NULL;
        snprintf(buf, len, "%s", reason ? reason : "TLS protocol error");
        break;
    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE:
        snprintf(buf, len, "no answer from the server in %d s", TIMEOUT_SEC);
        break;
    case SSL_ERROR_SYSCALL:
        if (saved_errno && is_timeout(saved_errno))
            snprintf(buf, len, "no answer from the server in %d s", TIMEOUT_SEC);
        else if (saved_errno)
            snprintf(buf, len, "%s", strerror(saved_errno));
        else
            snprintf(buf, len, "the server closed the connection");
        break;
    case SSL_ERROR_ZERO_RETURN:
        snprintf(buf, len, "the server closed the connection");
        break;
    default:
        snprintf(buf, len, "SSL_connect failed");
    }
    ERR_clear_error();
}

/*
 * One trial: resolve, connect, handshake, close. On success, replace *chain
 * and *verify with what this handshake got, and return 0. On failure, print
 * why and return -1.
 */
static int one_trial(SSL_CTX *ctx, const struct target *t, int family,
                     struct trial *tr, STACK_OF(X509) **chain, long *verify)
{
    struct addrinfo hints, *res = NULL, *ai;
    struct sockaddr_storage local;
    socklen_t locallen = sizeof local;
    struct timeval tv = { TIMEOUT_SEC, 0 };
    STACK_OF(X509) *peer;
    char remote[96], mine[96], why[256], group[64];
    unsigned char ip[16];
    SSL *ssl = NULL;
    int fd = -1, rc = -1, gai, ret, err;
    double t0;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    /* DNS */
    t0 = now_ms();
    gai = getaddrinfo(t->host, t->port, &hints, &res);
    tr->dns_ms = now_ms() - t0;
    if (gai != 0) {
        printf("  %-9s FAIL  %s: %s (after %.1f ms)\n", "dns", t->host,
               gai == EAI_SYSTEM ? strerror(errno) : gai_strerror(gai), tr->dns_ms);
        return -1;
    }
    ai = res;                       /* whatever getaddrinfo returns first */
    fmt_addr(ai->ai_addr, ai->ai_addrlen, remote, sizeof remote);
    printf("  %-9s %7.1f ms  %s -> %s (%s)\n", "dns", tr->dns_ms, t->host, remote,
           ai->ai_family == AF_INET6 ? "IPv6" : "IPv4");

    /* TCP: time only the connect call. The timeouts keep a blocking connect
     * and SSL_connect from waiting minutes on a dead server. */
    fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) {
        printf("  %-9s FAIL  socket: %s\n", "connect", strerror(errno));
        goto done;
    }
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    t0 = now_ms();
    ret = connect(fd, ai->ai_addr, ai->ai_addrlen);
    err = errno;
    tr->connect_ms = now_ms() - t0;
    if (ret != 0) {
        printf("  %-9s FAIL  -> %s: %s (after %.1f ms)\n", "connect", remote,
               is_timeout(err) ? "timed out" : strerror(err), tr->connect_ms);
        goto done;
    }
    if (getsockname(fd, (struct sockaddr *)&local, &locallen) == 0)
        fmt_addr((struct sockaddr *)&local, locallen, mine, sizeof mine);
    else
        snprintf(mine, sizeof mine, "?");
    printf("  %-9s %7.1f ms  %s -> %s\n", "connect", tr->connect_ms, mine, remote);

    /* TLS: time only SSL_connect. */
    ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, fd) != 1) {
        printf("  %-9s FAIL  could not set up TLS\n", "handshake");
        goto done;
    }
    if (ip_literal(t->host, ip)) {
        /* No SNI for an address; tell OpenSSL's verifier the address instead. */
        X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), t->host);
    } else {
        SSL_set_tlsext_host_name(ssl, t->host);     /* SNI */
        SSL_set1_host(ssl, t->host);                /* only for OpenSSL's verdict */
    }
    ERR_clear_error();
    t0 = now_ms();
    ret = SSL_connect(ssl);
    err = errno;
    tr->handshake_ms = now_ms() - t0;
    if (ret != 1) {
        tls_error(ssl, ret, err, why, sizeof why);
        printf("  %-9s FAIL  %s (after %.1f ms)\n", "handshake", why, tr->handshake_ms);
        goto done;
    }
    printf("  %-9s %7.1f ms  %s %s %s\n", "handshake", tr->handshake_ms,
           SSL_get_version(ssl), SSL_get_cipher_name(ssl), group_name(ssl, group, sizeof group));

    /* Keep this trial's chain and OpenSSL's verdict; the checks run after the
     * last trial. On a client the chain includes the leaf, in the order sent. */
    peer = SSL_get_peer_cert_chain(ssl);
    if (*chain)
        sk_X509_pop_free(*chain, X509_free);
    *chain = peer ? X509_chain_up_ref(peer) : NULL;
    *verify = SSL_get_verify_result(ssl);

    SSL_shutdown(ssl);              /* send close_notify; do not wait for one */
    ERR_clear_error();
    rc = 0;
done:
    SSL_free(ssl);
    if (fd >= 0)
        close(fd);
    freeaddrinfo(res);
    return rc;
}

/* ---------------------------------------------------------------------- */
/* The certificate, and the four checks                                    */
/* ---------------------------------------------------------------------- */

/* A SAN dNSName as a C string. Skips one with a NUL inside: that is the old
 * trick of getting "bank.com\0.evil.com" signed. */
static int dns_name(const GENERAL_NAME *gn, char *buf, size_t len)
{
    const unsigned char *d;
    int n;

    if (gn->type != GEN_DNS)
        return 0;
    d = ASN1_STRING_get0_data(gn->d.dNSName);
    n = ASN1_STRING_length(gn->d.dNSName);
    if (n <= 0 || (size_t)n >= len || memchr(d, '\0', (size_t)n))
        return 0;
    memcpy(buf, d, (size_t)n);
    buf[n] = '\0';
    return 1;
}

static void print_names(X509 *leaf)
{
    GENERAL_NAMES *sans = leaf ? X509_get_ext_d2i(leaf, NID_subject_alt_name, NULL, NULL) : NULL;
    char buf[300];
    int i, printed = 0;

    printf("  %-9s ", "names");
    for (i = 0; sans && i < sk_GENERAL_NAME_num(sans); i++) {
        const GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, i);
        int len = gn->type == GEN_IPADD ? ASN1_STRING_length(gn->d.iPAddress) : 0;

        if (dns_name(gn, buf, sizeof buf)) {
            printf("%s%s", printed++ ? ", " : "", buf);
        } else if (len == 4 || len == 16) {
            char text[INET6_ADDRSTRLEN];
            inet_ntop(len == 4 ? AF_INET : AF_INET6, ASN1_STRING_get0_data(gn->d.iPAddress),
                      text, sizeof text);
            printf("%sIP:%s", printed++ ? ", " : "", text);
        }
    }
    printf("%s\n", printed ? "" : "(none)");
    GENERAL_NAMES_free(sans);
}

static void asn1_date(const ASN1_TIME *t, char *buf, size_t len)
{
    struct tm tm;

    if (ASN1_TIME_to_tm(t, &tm) == 1)
        strftime(buf, len, "%Y-%m-%d", &tm);
    else
        snprintf(buf, len, "?");
}

static void print_validity(X509 *leaf)
{
    int total = 0, left = 0, secs;
    char from[16], to[16];

    if (!leaf)
        return;
    ASN1_TIME_diff(&total, &secs, X509_get0_notBefore(leaf), X509_get0_notAfter(leaf));
    ASN1_TIME_diff(&left, &secs, NULL, X509_get0_notAfter(leaf));
    asn1_date(X509_get0_notBefore(leaf), from, sizeof from);
    asn1_date(X509_get0_notAfter(leaf), to, sizeof to);
    printf("  %-9s %d days, %d left  (%s to %s)\n", "valid", total, left, from, to);
}

static void print_chain(STACK_OF(X509) *chain)
{
    char s[NAME_LEN], is[NAME_LEN], label[24];
    int i;

    for (i = 0; chain && i < sk_X509_num(chain); i++) {
        X509 *c = sk_X509_value(chain, i);
        X509_NAME_oneline(X509_get_subject_name(c), s, sizeof s);
        X509_NAME_oneline(X509_get_issuer_name(c), is, sizeof is);
        snprintf(label, sizeof label, "chain %d", i);
        printf("  %-9s s: %s\n  %-9s i: %s\n", label, s, "", is);
    }
}

/* dates: every certificate the server sent is valid right now. */
static int check_dates(STACK_OF(X509) *chain, char *msg, size_t len)
{
    int i, n = chain ? sk_X509_num(chain) : 0, ok = 1, days, secs;

    msg[0] = '\0';
    if (n == 0) {
        addf(msg, len, "the server sent no certificate");
        return 0;
    }
    for (i = 0; i < n; i++) {
        X509 *c = sk_X509_value(chain, i);
        const ASN1_TIME *nb = X509_get0_notBefore(c), *na = X509_get0_notAfter(c);

        if (X509_cmp_current_time(nb) >= 0) {       /* 0 means unreadable */
            ok = 0;
            ASN1_TIME_diff(&days, &secs, NULL, nb);
            addf(msg, len, "chain %d is not valid for another %d days", i, days);
        }
        if (X509_cmp_current_time(na) <= 0) {
            ok = 0;
            ASN1_TIME_diff(&days, &secs, na, NULL);
            if (days > 0)
                addf(msg, len, "chain %d expired %d days ago", i, days);
            else
                addf(msg, len, "chain %d expired less than a day ago", i);
        }
    }
    if (ok)
        addf(msg, len, "all %d valid now", n);
    return ok;
}

/* One SAN against the host. A '*' may only be the whole leftmost label, and
 * it matches exactly one label. */
static int name_matches(const char *pattern, const char *host)
{
    char pat[300];
    const char *suffix, *rest, *p;
    size_t pl;
    int dots = 0;

    snprintf(pat, sizeof pat, "%s", pattern);
    pl = strlen(pat);
    if (pl > 1 && pat[pl - 1] == '.')
        pat[pl - 1] = '\0';

    if (pat[0] == '*' && pat[1] == '.') {
        suffix = pat + 1;                           /* ".badssl.com" */
        for (p = suffix; *p; p++)
            dots += *p == '.';
        if (strchr(suffix, '*') || dots < 2)        /* one '*', and never *.com */
            return 0;
        rest = strchr(host, '.');                   /* the host minus its first label */
        return rest && rest != host && strcasecmp(rest, suffix) == 0;
    }
    if (strchr(pat, '*'))                           /* '*' that is not a whole label */
        return 0;
    return strcasecmp(pat, host) == 0;
}

/* name: the host matches one of the leaf's DNS names. The CN is ignored. */
static int check_name(X509 *leaf, const char *host_in, char *msg, size_t len)
{
    GENERAL_NAMES *sans;
    unsigned char ip[16];
    char host[256], name[300];
    size_t hl;
    int i, iplen, count = 0, found = 0;

    msg[0] = '\0';
    if (!leaf) {
        addf(msg, len, "the server sent no certificate");
        return 0;
    }
    snprintf(host, sizeof host, "%s", host_in);
    hl = strlen(host);
    if (hl > 1 && host[hl - 1] == '.')              /* "example.com." is example.com */
        host[hl - 1] = '\0';
    iplen = ip_literal(host, ip);

    sans = X509_get_ext_d2i(leaf, NID_subject_alt_name, NULL, NULL);
    for (i = 0; sans && i < sk_GENERAL_NAME_num(sans) && !found; i++) {
        const GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, i);

        if (iplen && gn->type == GEN_IPADD) {
            count++;
            if (ASN1_STRING_length(gn->d.iPAddress) == iplen
                && memcmp(ASN1_STRING_get0_data(gn->d.iPAddress), ip, (size_t)iplen) == 0) {
                addf(msg, len, "%s matches IP:%s", host, host);
                found = 1;
            }
        } else if (!iplen && dns_name(gn, name, sizeof name)) {
            count++;
            if (name_matches(name, host)) {
                addf(msg, len, "%s matches %s", host, name);
                found = 1;
            }
        }
    }
    GENERAL_NAMES_free(sans);
    if (found)
        return 1;
    if (count == 0)
        addf(msg, len, "the leaf has no %s names (its Common Name does not count)",
             iplen ? "IP address" : "DNS");
    else
        addf(msg, len, "%s matches none of the leaf's %d %s names", host, count,
             iplen ? "IP address" : "DNS");
    return 0;
}

/* links: chain[i] was issued by chain[i+1], by name and by signature. */
static int check_links(STACK_OF(X509) *chain, char *msg, size_t len)
{
    int i, n = chain ? sk_X509_num(chain) : 0, ok = 1;

    msg[0] = '\0';
    if (n == 0) {
        addf(msg, len, "the server sent no certificate");
        return 0;
    }
    for (i = 0; i + 1 < n; i++) {
        X509 *c = sk_X509_value(chain, i), *next = sk_X509_value(chain, i + 1);
        EVP_PKEY *key = X509_get0_pubkey(next);

        if (X509_NAME_cmp(X509_get_issuer_name(c), X509_get_subject_name(next)) != 0) {
            ok = 0;
            addf(msg, len, "chain %d's issuer is not chain %d's subject", i, i + 1);
        }
        if (!key || X509_verify(c, key) != 1) {
            ok = 0;
            addf(msg, len, "chain %d's signature does not check with chain %d's key", i, i + 1);
        }
    }
    ERR_clear_error();
    if (ok && n == 1)
        addf(msg, len, "1 certificate, no links to check");
    else if (ok)
        addf(msg, len, "%d certificates, every signature checks", n);
    return ok;
}

/* root: walking up from the leaf, some certificate in the chain is signed by
 * a root in the system trust store. */
static int check_root(SSL_CTX *ctx, STACK_OF(X509) *chain, char *msg, size_t len)
{
    X509_STORE_CTX *sctx;
    char name[NAME_LEN];
    int i, n = chain ? sk_X509_num(chain) : 0, ok = 0;

    msg[0] = '\0';
    if (n == 0) {
        addf(msg, len, "the server sent no certificate");
        return 0;
    }
    sctx = X509_STORE_CTX_new();
    if (!sctx || X509_STORE_CTX_init(sctx, SSL_CTX_get_cert_store(ctx),
                                     sk_X509_value(chain, 0), NULL) != 1) {
        addf(msg, len, "could not open the trust store");
        X509_STORE_CTX_free(sctx);
        return 0;
    }
    for (i = 0; i < n && !ok; i++) {
        X509 *c = sk_X509_value(chain, i), *root = NULL;
        EVP_PKEY *key;

        /* The store's candidate issuer, found by name (and key identifier). */
        if (X509_STORE_CTX_get1_issuer(&root, sctx, c) != 1 || !root)
            continue;
        /* A matching name is not enough: the root's key must check the signature. */
        key = X509_get0_pubkey(root);
        X509_NAME_oneline(X509_get_subject_name(root), name, sizeof name);
        if (key && X509_verify(c, key) == 1) {
            msg[0] = '\0';
            addf(msg, len, "chain %d is signed by %s", i, name);
            ok = 1;
        } else {
            addf(msg, len, "chain %d names %s in the store, but its signature does not check",
                 i, name);
        }
        X509_free(root);
    }
    ERR_clear_error();
    if (!ok && msg[0] == '\0') {
        X509_NAME_oneline(X509_get_issuer_name(sk_X509_value(chain, n - 1)), name, sizeof name);
        addf(msg, len, "no root in the trust store signed any of the %d certificates; "
             "the last one's issuer is %s", n, name);
    }
    X509_STORE_CTX_free(sctx);
    return ok;
}

static void show(const char *what, int ok, const char *msg)
{
    if (msg[0])
        printf("  %-9s %-5s %s\n", what, ok ? "ok" : "FAIL", msg);
    else
        printf("  %-9s %s\n", what, ok ? "ok" : "FAIL");
}

/* Print the certificate and the four checks. Returns 1 if all four pass. */
static int check_chain(SSL_CTX *ctx, const struct target *t, STACK_OF(X509) *chain, long verify)
{
    X509 *leaf = chain && sk_X509_num(chain) > 0 ? sk_X509_value(chain, 0) : NULL;
    char msg[MSG_LEN];
    int dates, name, links, root, pass, openssl_ok = verify == X509_V_OK;

    print_names(leaf);
    print_validity(leaf);
    print_chain(chain);

    /* All four, every time, even after one fails. */
    dates = check_dates(chain, msg, sizeof msg);
    show("dates", dates, msg);
    name = check_name(leaf, t->host, msg, sizeof msg);
    show("name", name, msg);
    links = check_links(chain, msg, sizeof msg);
    show("links", links, msg);
    root = check_root(ctx, chain, msg, sizeof msg);
    show("root", root, msg);

    pass = dates && name && links && root;
    printf("  %-9s %s\n", "openssl", openssl_ok ? "ok" : X509_verify_cert_error_string(verify));
    printf("  %-9s %s\n", "result", pass ? "PASS" : "FAIL");
    if (pass != openssl_ok)
        printf("  %-9s tlscheck and openssl disagree about this chain\n", "note");
    return pass;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;

    return (x > y) - (x < y);
}

static double median(double *v, int n)
{
    return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
}

/* Every trial of one target, then its certificate and its summary line. */
static int run_target(SSL_CTX *ctx, const struct target *t, int family, int trials)
{
    double *conn = calloc((size_t)trials, sizeof *conn);
    double *hs = calloc((size_t)trials, sizeof *hs);
    STACK_OF(X509) *chain = NULL;
    struct trial tr;
    long verify = X509_V_OK;
    int i, good = 0, last_good = 0, status;

    if (!conn || !hs) {
        fprintf(stderr, "%s: out of memory\n", prog);
        exit(EXIT_UNREACHABLE);
    }
    for (i = 0; i < trials; i++) {
        printf("%s  trial %d\n", t->arg, i + 1);
        memset(&tr, 0, sizeof tr);
        if (one_trial(ctx, t, family, &tr, &chain, &verify) == 0) {
            conn[good] = tr.connect_ms;
            hs[good] = tr.handshake_ms;
            good++;
            last_good = i + 1;
        }
    }

    if (good == 0) {
        printf("  %-9s could not be reached\n", "result");
        status = EXIT_UNREACHABLE;
    } else {
        if (last_good != trials)
            printf("  (the certificate below is from trial %d, the last one that finished)\n",
                   last_good);
        status = check_chain(ctx, t, chain, verify) ? EXIT_PASS : EXIT_CHECK_FAILED;
        if (good != trials)
            status = EXIT_UNREACHABLE;              /* a failed trial wins over a failed check */
    }

    if (good > 0) {
        qsort(conn, (size_t)good, sizeof *conn, cmp_double);
        qsort(hs, (size_t)good, sizeof *hs, cmp_double);
        printf("%s  connect min %.1f ms, median %.1f ms; handshake min %.1f ms, median %.1f ms",
               t->arg, conn[0], median(conn, good), hs[0], median(hs, good));
        if (good != trials)
            printf("  (%d of %d trials failed)", trials - good, trials);
        printf("\n");
    } else {
        printf("%s  no trial finished the handshake\n", t->arg);
    }

    if (chain)
        sk_X509_pop_free(chain, X509_free);
    free(conn);
    free(hs);
    return status;
}

int main(int argc, char **argv)
{
    struct target *targets;
    SSL_CTX *ctx;
    char *stop;
    long n;
    int opt, i, ntargets, bad = 0, family = AF_UNSPEC, trials = 1;
    int saw4 = 0, saw6 = 0, status = EXIT_PASS, s;

    setvbuf(stdout, NULL, _IOLBF, 0);   /* keep stdout and stderr in order under tee */
    signal(SIGPIPE, SIG_IGN);           /* a server that hangs up must not kill us */

    while ((opt = getopt(argc, argv, "46n:h")) != -1) {
        switch (opt) {
        case '4':
            saw4 = 1;
            family = AF_INET;
            break;
        case '6':
            saw6 = 1;
            family = AF_INET6;
            break;
        case 'n':
            errno = 0;
            n = strtol(optarg, &stop, 10);
            if (errno || stop == optarg || *stop != '\0' || n < 1 || n > MAX_TRIALS) {
                fprintf(stderr, "%s: -n needs a whole number from 1 to %d, not '%s'\n",
                        prog, MAX_TRIALS, optarg);
                usage(stderr);
                return EXIT_UNREACHABLE;
            }
            trials = (int)n;
            break;
        case 'h':
            usage(stdout);
            return EXIT_PASS;
        default:                        /* getopt has already said what was wrong */
            usage(stderr);
            return EXIT_UNREACHABLE;
        }
    }
    if (saw4 && saw6) {
        fprintf(stderr, "%s: -4 and -6 cannot be used together\n", prog);
        usage(stderr);
        return EXIT_UNREACHABLE;
    }
    ntargets = argc - optind;
    if (ntargets == 0) {
        fprintf(stderr, "%s: no targets given\n", prog);
        usage(stderr);
        return EXIT_UNREACHABLE;
    }
    targets = calloc((size_t)ntargets, sizeof *targets);
    if (!targets) {
        fprintf(stderr, "%s: out of memory\n", prog);
        return EXIT_UNREACHABLE;
    }
    for (i = 0; i < ntargets; i++)
        if (parse_target(argv[optind + i], &targets[i]) != 0)
            bad = 1;
    if (bad) {
        usage(stderr);
        free(targets);
        return EXIT_UNREACHABLE;
    }

    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        free(targets);
        return EXIT_UNREACHABLE;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);     /* we make the checks ourselves */
    if (SSL_CTX_set_default_verify_paths(ctx) != 1)     /* the system trust store */
        fprintf(stderr, "%s: warning: could not load the system trust store\n", prog);

    for (i = 0; i < ntargets; i++) {
        if (i > 0)
            printf("\n");
        s = run_target(ctx, &targets[i], family, trials);
        if (s == EXIT_UNREACHABLE)
            status = EXIT_UNREACHABLE;
        else if (s == EXIT_CHECK_FAILED && status != EXIT_UNREACHABLE)
            status = EXIT_CHECK_FAILED;
    }

    SSL_CTX_free(ctx);
    free(targets);
    return status;
}
