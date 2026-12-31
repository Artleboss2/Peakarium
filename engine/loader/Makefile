CXX ?= c++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Werror
SRCS := container.cpp image.cpp linker.cpp
HEADERS := loader.hpp

all: build/loader_tests

build:
	@mkdir -p build

build/loader_tests: $(SRCS) tests/test_loader.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -I. $(SRCS) tests/test_loader.cpp -o $@

test: build/loader_tests
	./build/loader_tests

clean:
	rm -rf build

.PHONY: all test clean
