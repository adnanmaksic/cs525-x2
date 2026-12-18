/*
 * Unit tests for tlscheck's name matching and target parsing. It includes
 * tlscheck.c itself so it can reach the static functions.
 *
 *   make test
 */
#define main tlscheck_main
#include "../tlscheck.c"
#undef main

static int failures;

static void expect_match(const char *pattern, const char *host, int want)
{
    int got = name_matches(pattern, host);

    if (got != want) {
        failures++;
        printf("FAIL  name_matches(\"%s\", \"%s\") = %d, want %d\n", pattern, host, got, want);
    }
}

static void expect_target(const char *arg, int want_ok, const char *host, const char *port)
{
    struct target t;
    int ok = parse_target(arg, &t) == 0;

    if (ok != want_ok || (ok && (strcmp(t.host, host) != 0 || strcmp(t.port, port) != 0))) {
        failures++;
        printf("FAIL  parse_target(\"%s\"): ok=%d host=%s port=%s\n", arg, ok,
               ok ? t.host : "-", ok ? t.port : "-");
    }
}

int main(void)
{
    /* The three cases from the assignment. */
    expect_match("*.badssl.com", "expired.badssl.com", 1);
    expect_match("*.badssl.com", "badssl.com", 0);
    expect_match("*.badssl.com", "a.b.badssl.com", 0);
    /* '*' only as the whole leftmost label, and never over a TLD. */
    expect_match("f*.badssl.com", "foo.badssl.com", 0);
    expect_match("*o.badssl.com", "foo.badssl.com", 0);
    expect_match("a.*.badssl.com", "a.b.badssl.com", 0);
    expect_match("*.*.badssl.com", "a.b.badssl.com", 0);
    expect_match("*.com", "badssl.com", 0);
    expect_match("*", "localhost", 0);
    expect_match("*.badssl.com", ".badssl.com", 0);
    /* Exact names: case does not matter, a trailing dot does not matter. */
    expect_match("www.Example.COM", "www.example.com", 1);
    expect_match("www.example.com.", "www.example.com", 1);
    expect_match("www.example.com", "example.com", 0);
    expect_match("example.com", "www.example.com", 0);

    fclose(stderr);                     /* the error cases print; we only want the verdicts */
    expect_target("example.com", 1, "example.com", "443");
    expect_target("example.com:8443", 1, "example.com", "8443");
    expect_target("[::1]:4433", 1, "::1", "4433");
    expect_target("[::1]", 1, "::1", "443");
    expect_target("1.2.3.4:443", 1, "1.2.3.4", "443");
    expect_target("", 0, "", "");
    expect_target(":443", 0, "", "");
    expect_target("example.com:", 0, "", "");
    expect_target("example.com:0", 0, "", "");
    expect_target("example.com:65536", 0, "", "");
    expect_target("example.com:44a", 0, "", "");
    expect_target("example.com:-1", 0, "", "");
    expect_target("https://example.com", 0, "", "");
    expect_target("a:b:c", 0, "", "");
    expect_target("[::1", 0, "", "");
    expect_target("[::1]x", 0, "", "");
    expect_target("exa mple.com", 0, "", "");
    expect_target("example.com/path", 0, "", "");

    printf("unit tests: %s (%d failed)\n", failures ? "FAIL" : "ok", failures);
    return failures != 0;
}
