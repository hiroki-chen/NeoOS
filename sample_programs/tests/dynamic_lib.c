// A real DT_NEEDED dependency. The loader must apply the data relocation,
// allocate TLS and run the constructor before the first call from main.
static _Thread_local int counter = 40;
static int initial;
static int *const relocated = &initial;

__attribute__((constructor)) static void init(void) {
    initial = 1;
}

int neoos_next(void) {
    return ++counter + *relocated;
}
