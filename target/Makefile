CC ?= cc
CFLAGS ?= -O0 -g -Wall -Wextra -Wpedantic -fno-builtin-strcmp -fno-omit-frame-pointer
LDFLAGS ?= -rdynamic

BUILD_DIR := build
TARGET := $(BUILD_DIR)/vault

.PHONY: all clean

all: $(TARGET)

$(TARGET): vault.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

$(BUILD_DIR):
	mkdir -p $@

clean:
	rm -rf $(BUILD_DIR)
