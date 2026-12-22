// Temporary #191 probe: this file is not built (CMake only globs *_test.cpp),
// but cppcheck must reject the null dereference once tests/ is scanned.
void cppcheck_injection_probe() {
    int* ptr = nullptr;
    *ptr = 1;
}
