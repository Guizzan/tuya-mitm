/*
 * psk_proxy.c — TLS-PSK (Identity 01) MQTT bridge for Tuya S-Link SL-EG01
 *
 * Listens on :8886, terminates TLS-PSK using the Identity 01 derivation,
 * then forwards plain MQTT to mosquitto on :1883.
 *
 * PSK derivation (Identity 01 / pre-Sep 2019 Tuya firmware):
 *   HINT = "1dHRsc2NjbHltbGx3eWh50000000000000000"  (38 bytes)
 *   key  = MD5( HINT[-16:] )          // MD5("0000000000000000") — fixed
 *   iv   = MD5( identity[1:] )        // strip leading 0x01 byte
 *   psk  = AES-128-CBC( key, iv, identity[1:33] )    // 32-byte result
 *
 * Build:
 *   gcc -O2 -Wall -o psk_proxy psk_proxy.c -lssl -lcrypto -lpthread
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>

/* ── configuration ─────────────────────────────────────────────────────── */
#define LISTEN_PORT 8886
#define MQTT_HOST "127.0.0.1"
#define MQTT_PORT 1883

/* Identity 01 PSK hint — 38-byte ASCII string */
static const char HINT[] = "1dHRsc2NjbHltbGx3eWh50000000000000000";

/* ── logging helpers ────────────────────────────────────────────────────── */
static void logf_(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    printf("[PSK] ");
    vprintf(fmt, ap);
    putchar('\n');
    fflush(stdout);
    va_end(ap);
}
#define LOGF logf_

static void hex_dump(const char *label, const unsigned char *data, size_t len)
{
    printf("[PSK]  %s (hex): ", label);
    for (size_t i = 0; i < len; i++)
        printf("%02x", data[i]);
    putchar('\n');
    fflush(stdout);
}

/* ── crypto helpers ─────────────────────────────────────────────────────── */
static void md5_of(const void *data, size_t len, unsigned char out[16])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int outlen = 16;
    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, out, &outlen);
    EVP_MD_CTX_free(ctx);
}

static void aes128cbc_enc(const unsigned char key[16],
                          const unsigned char iv_src[16],
                          const unsigned char plain[32],
                          unsigned char cipher_out[32])
{
    unsigned char iv[16];
    memcpy(iv, iv_src, 16); /* EVP modifies IV in-place */
    int outl = 0, tot = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
    EVP_CIPHER_CTX_set_padding(ctx, 0); /* exact 2-block input, no PKCS7 */
    EVP_EncryptUpdate(ctx, cipher_out, &outl, plain, 32);
    tot += outl;
    EVP_EncryptFinal_ex(ctx, cipher_out + tot, &outl);
    EVP_CIPHER_CTX_free(ctx);
}

/* ── PSK server callback ────────────────────────────────────────────────── */
/*
 * OpenSSL calls this when the client sends its PSK identity.
 * We must fill psk[] with the pre-shared key and return its byte length.
 * Returning 0 causes a handshake failure.
 */
static unsigned int psk_server_cb(SSL *ssl,
                                  const char *identity,
                                  unsigned char *psk,
                                  unsigned int max_psk_len)
{
    (void)ssl;

    size_t id_len = strlen(identity);
    const unsigned char *id_bytes = (const unsigned char *)identity;

    /* ── log the identity ── */
    LOGF("=== PSK CALLBACK FIRED ===");
    LOGF("identity string (%zu bytes): \"%.*s\"", id_len, (int)id_len, identity);
    hex_dump("identity", id_bytes, id_len);

    /* write to a dedicated file — guaranteed independent of stdout buffering */
    {
        FILE *f = fopen("/tmp/device_psk.txt", "a");
        if (f)
        {
            fprintf(f, "identity_len=%zu  hex=", id_len);
            for (size_t i = 0; i < id_len; i++)
                fprintf(f, "%02x", id_bytes[i]);
            fprintf(f, "  str=\"%.*s\"\n", (int)id_len, identity);
            fclose(f);
        }
    }

    if (max_psk_len < 32)
    {
        LOGF("ERROR: max_psk_len=%u is too small (need 32)", max_psk_len);
        return 0;
    }

    /* ── Identity 01 derivation ── */

    /* raw = identity[1:]  (strip the leading 0x01 type byte) */
    const unsigned char *raw = id_bytes + (id_len > 0 ? 1 : 0);
    size_t raw_len = id_len > 0 ? id_len - 1 : 0;

    /* key = MD5(HINT[-16:]) — last 16 bytes of hint = "0000000000000000" */
    unsigned char key[16];
    size_t hint_len = strlen(HINT);
    md5_of((const unsigned char *)HINT + hint_len - 16, 16, key);
    hex_dump("key (MD5 of hint tail)", key, 16);

    /* iv = MD5(raw) */
    unsigned char iv[16];
    md5_of(raw, raw_len, iv);
    hex_dump("iv  (MD5 of raw)", iv, 16);

    /* block = first 32 bytes of raw, zero-padded if shorter */
    unsigned char block[32] = {0};
    size_t copy = raw_len < 32 ? raw_len : 32;
    memcpy(block, raw, copy);

    /* psk = AES-128-CBC(key, iv, block) → 32 bytes */
    aes128cbc_enc(key, iv, block, psk);

    hex_dump("derived PSK", psk, 32);

    {
        FILE *f = fopen("/tmp/device_psk.txt", "a");
        if (f)
        {
            fprintf(f, "derived_psk=");
            for (int i = 0; i < 32; i++)
                fprintf(f, "%02x", psk[i]);
            fprintf(f, "\n");
            fclose(f);
        }
    }

    LOGF("PSK derivation OK, returning 32 bytes");
    return 32;
}

/* ── per-connection bridge ──────────────────────────────────────────────── */
/*
 * Single-threaded event loop: multiplex SSL fd <-> plain MQTT fd.
 * We never share the SSL object across threads, avoiding OpenSSL thread issues.
 */
static void run_bridge(SSL *ssl, int mqtt_fd,
                       const char *peer_ip, int peer_port)
{
    int ssl_fd = SSL_get_fd(ssl);
    char buf[4096];
    LOGF("bridge started for %s:%d", peer_ip, peer_port);

    for (;;)
    {
        /* If SSL has buffered bytes, don't block in select */
        int pending = SSL_pending(ssl);

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ssl_fd, &rfds);
        FD_SET(mqtt_fd, &rfds);
        int maxfd = ssl_fd > mqtt_fd ? ssl_fd : mqtt_fd;
        struct timeval tv = {120, 0};

        int r = pending ? 1 : select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (r < 0 && errno == EINTR)
            continue;
        if (r == 0)
        {
            LOGF("session timeout for %s:%d", peer_ip, peer_port);
            break;
        }
        if (r < 0)
            break;

        /* SSL → MQTT */
        if (pending || FD_ISSET(ssl_fd, &rfds))
        {
            int n = SSL_read(ssl, buf, (int)sizeof(buf));
            if (n <= 0)
            {
                int e = SSL_get_error(ssl, n);
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
                    continue;
                LOGF("SSL_read closed/error %d for %s:%d", e, peer_ip, peer_port);
                break;
            }
            if (write(mqtt_fd, buf, (size_t)n) != n)
            {
                LOGF("write to MQTT broker failed");
                break;
            }
        }

        /* MQTT → SSL */
        if (!pending && FD_ISSET(mqtt_fd, &rfds))
        {
            int n = (int)read(mqtt_fd, buf, sizeof(buf));
            if (n <= 0)
            {
                LOGF("MQTT broker closed connection");
                break;
            }
            if (SSL_write(ssl, buf, n) <= 0)
            {
                LOGF("SSL_write failed");
                break;
            }
        }
    }

    LOGF("bridge closed for %s:%d", peer_ip, peer_port);
}

typedef struct
{
    SSL *ssl;
    int mqtt_fd;
    char peer_ip[INET_ADDRSTRLEN];
    int peer_port;
} conn_t;

static void *conn_thread(void *arg)
{
    conn_t *c = arg;
    run_bridge(c->ssl, c->mqtt_fd, c->peer_ip, c->peer_port);
    close(c->mqtt_fd);
    SSL_shutdown(c->ssl);
    SSL_free(c->ssl);
    free(c);
    return NULL;
}

/* ── main ───────────────────────────────────────────────────────────────── */
int main(void)
{
    OPENSSL_init_ssl(0, NULL);
    OPENSSL_init_crypto(0, NULL);

    /* ── Build SSL context ── */
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx)
    {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    /* TLS 1.2 only — device uses TLS 1.2 PSK */
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);

    /* PSK cipher — SECLEVEL=0 needed: PSK without DHE has no forward secrecy */
    if (!SSL_CTX_set_cipher_list(ctx, "PSK-AES128-CBC-SHA256:@SECLEVEL=0"))
    {
        LOGF("set_cipher_list failed");
        ERR_print_errors_fp(stderr);
        return 1;
    }

    /* Register PSK callback and identity hint */
    SSL_CTX_set_psk_server_callback(ctx, psk_server_cb);
    SSL_CTX_use_psk_identity_hint(ctx, HINT);

    /* ── Listening socket ── */
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0)
    {
        perror("socket");
        return 1;
    }

    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = INADDR_ANY;
    sa.sin_port = htons(LISTEN_PORT);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) < 0)
    {
        perror("bind");
        return 1;
    }
    listen(srv, 10);

    LOGF("Listening on 0.0.0.0:%d  →  MQTT %s:%d", LISTEN_PORT, MQTT_HOST, MQTT_PORT);
    LOGF("PSK hint: %s", HINT);
    LOGF("Cipher:   PSK-AES128-CBC-SHA256");

    /* ── Accept loop ── */
    for (;;)
    {
        struct sockaddr_in caddr;
        socklen_t clen = sizeof(caddr);
        int conn = accept(srv, (struct sockaddr *)&caddr, &clen);
        if (conn < 0)
        {
            perror("accept");
            continue;
        }

        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &caddr.sin_addr, ip, sizeof(ip));
        int port = ntohs(caddr.sin_port);
        LOGF("TCP connection from %s:%d", ip, port);

        /* TLS-PSK handshake */
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, conn);

        if (SSL_accept(ssl) <= 0)
        {
            LOGF("TLS handshake FAILED from %s:%d:", ip, port);
            ERR_print_errors_fp(stdout);
            fflush(stdout);
            SSL_free(ssl);
            close(conn);
            continue;
        }

        LOGF("TLS handshake OK — cipher=%s  from %s:%d", SSL_get_cipher(ssl), ip, port);

        /* Connect to MQTT broker */
        int mqtt_fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in msa = {0};
        msa.sin_family = AF_INET;
        msa.sin_port = htons(MQTT_PORT);
        inet_pton(AF_INET, MQTT_HOST, &msa.sin_addr);

        if (connect(mqtt_fd, (struct sockaddr *)&msa, sizeof(msa)) < 0)
        {
            LOGF("Cannot reach MQTT broker: %s", strerror(errno));
            SSL_shutdown(ssl);
            SSL_free(ssl);
            close(conn);
            close(mqtt_fd);
            continue;
        }
        LOGF("Connected to MQTT broker %s:%d", MQTT_HOST, MQTT_PORT);

        /* Spawn per-connection thread for the bridge */
        conn_t *c = malloc(sizeof(*c));
        c->ssl = ssl;
        c->mqtt_fd = mqtt_fd;
        memcpy(c->peer_ip, ip, INET_ADDRSTRLEN);
        c->peer_port = port;

        pthread_t tid;
        pthread_create(&tid, NULL, conn_thread, c);
        pthread_detach(tid);
    }

    SSL_CTX_free(ctx);
    return 0;
}
