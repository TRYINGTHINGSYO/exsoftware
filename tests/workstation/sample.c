/* Synthetic pricing example. Freestanding. Never run these test images. */
#ifdef _WIN32
#define PUBLIC __declspec(dllexport)
#else
#define PUBLIC __attribute__((visibility("default")))
#endif
#define FN PUBLIC __attribute__((noinline))
#ifndef REVISION
#define REVISION 1
#endif

FN unsigned subtotal(unsigned units) { return units * 3 + 7; }
FN unsigned delivery(unsigned zones) { return zones + 5; }
FN unsigned discount(unsigned total) { return total - (REVISION == 1 ? 2 : 9); }
FN unsigned checkout(unsigned units) {
    unsigned value = subtotal(units);
    if (value > 42) value = discount(value);
    return value + delivery(units);
}
FN unsigned start(void) { return checkout(12) + 1; }
