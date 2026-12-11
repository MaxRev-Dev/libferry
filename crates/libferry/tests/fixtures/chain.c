/* A trusted, deliberately tiny A -> B -> C fixture. */
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#define IMPORT __declspec(dllimport)
#else
#define EXPORT
#define IMPORT
#endif

#if defined(BUILD_C)
EXPORT int fixture_c(void) { return 40; }
#elif defined(BUILD_B)
IMPORT int fixture_c(void);
EXPORT int fixture_b(void) { return fixture_c() + 1; }
#elif defined(BUILD_A)
#include <stdio.h>
IMPORT int fixture_b(void);
EXPORT int fixture_a(void) {
    puts("libferry fixture");
    return fixture_b() + 1;
}
#else
IMPORT int fixture_a(void);
int main(void) { return fixture_a() == 42 ? 0 : 1; }
#endif
