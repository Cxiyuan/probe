// Temporary #199 probe: cppcheck must still reject this null dereference.
void cppcheck_speed_injection_probe() {
    int* ptr = nullptr;
    *ptr = 1;
}
