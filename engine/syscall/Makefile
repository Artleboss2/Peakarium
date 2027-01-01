CXX ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Werror
SRCS := syscall_layer.cpp memory.cpp files.cpp fs_meta.cpp ioctl.cpp process.cpp process_meta.cpp signal.cpp sockets.cpp poll.cpp
HEADERS := syscall_layer.hpp internal.hpp linux_abi.hpp

all: build/syscall_tests

build:
	@mkdir -p build

build/syscall_tests: $(SRCS) tests/test_main.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -I. $(SRCS) tests/test_main.cpp -o $@

test: build/syscall_tests
	./build/syscall_tests

clean:
	rm -rf build

.PHONY: all test clean
