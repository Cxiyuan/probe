#include <cstdio>
#include <exception>

#include "test_support.h"

int main() {
    int failed = 0;
    const auto& tests = test::registry();
    for (const auto& test_case : tests) {
        try {
            test_case.fn();
            std::printf("PASS %s\n", test_case.name.c_str());
        } catch (const test::Failure& failure) {
            ++failed;
            std::printf("FAIL %s: %s\n", test_case.name.c_str(), failure.what());
        } catch (const std::exception& exception) {
            ++failed;
            std::printf("FAIL %s: unexpected exception: %s\n", test_case.name.c_str(),
                        exception.what());
        } catch (...) {
            ++failed;
            std::printf("FAIL %s: unknown exception\n", test_case.name.c_str());
        }
        std::fflush(stdout);
    }
    std::printf("%zu test(s), %d failed\n", tests.size(), failed);
    return failed == 0 ? 0 : 1;
}
