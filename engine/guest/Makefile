CXX ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Werror
SRCS := guest_system.cpp front_libc.cpp front_log.cpp front_assets.cpp \
	front_egl.cpp front_gles.cpp front_audio.cpp front_opensl.cpp
LOADER_HEADERS := $(wildcard ../loader/*.hpp)
SYSCALL_HEADERS := $(wildcard ../syscall/*.hpp)
HEADERS := guest_system.hpp internal.hpp $(LOADER_HEADERS) $(SYSCALL_HEADERS)
LOADER_SRCS := ../loader/container.cpp ../loader/image.cpp ../loader/linker.cpp
SYSCALL_SRCS := ../syscall/syscall_layer.cpp ../syscall/memory.cpp ../syscall/files.cpp \
	../syscall/fs_meta.cpp ../syscall/ioctl.cpp ../syscall/process.cpp \
	../syscall/process_meta.cpp ../syscall/signal.cpp ../syscall/sockets.cpp ../syscall/poll.cpp
OBJS := $(SRCS:%.cpp=build/%.o)

all: build/guest_tests

build:
	@mkdir -p build

build/%.o: %.cpp $(HEADERS) | build
	$(CXX) $(CXXFLAGS) -I. -I../loader -I../syscall -c $< -o $@

build/libpeakarium_guest.a: $(OBJS)
	ar rcs $@ $(OBJS)

build/guest_tests: $(SRCS) tests/test_guest.cpp $(HEADERS) $(LOADER_SRCS) $(SYSCALL_SRCS) | build
	$(CXX) $(CXXFLAGS) -I. -I../loader -I../syscall $(SRCS) $(LOADER_SRCS) $(SYSCALL_SRCS) \
		tests/test_guest.cpp -o $@ -pthread

lib: build/libpeakarium_guest.a

test: build/guest_tests
	./build/guest_tests

clean:
	rm -rf build

.PHONY: all lib test clean
