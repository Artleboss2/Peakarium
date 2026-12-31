CXX ?= c++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Werror
SRCS := src/elf.cpp src/macho.cpp src/x18.cpp
HEADERS := src/converter.hpp src/a64.hpp

all: build/peakarium-converter

build:
	@mkdir -p build

build/peakarium-converter: $(SRCS) src/main.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -Isrc $(SRCS) src/main.cpp -o $@

build/converter_tests: $(SRCS) tests/test_main.cpp tests/elf_writer.hpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -Isrc $(SRCS) tests/test_main.cpp -o $@

test: build/peakarium-converter build/converter_tests
	./build/converter_tests tests/fixtures

clean:
	rm -rf build

.PHONY: all test clean
