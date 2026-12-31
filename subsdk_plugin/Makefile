# Standalone Nintendo Switch subsdk1 (NSO0 / MOD0) build for totk-engine-hook
# Zero libc / zero libnx / zero unresolved symbols — pure ARM64 C++20 PIC!

PREFIX      := aarch64-none-elf-
CXX         := $(PREFIX)g++
AS          := $(PREFIX)gcc
LD          := $(PREFIX)g++
OBJDUMP     := $(PREFIX)objdump
READELF     := $(PREFIX)readelf
SIZE        := $(PREFIX)size
ELF2NSO     := elf2nso

TARGET      := totk-engine-hook
TITLE_ID    := 0100F2C0115B6000
STAGE_DIR   := out/atmosphere/contents/$(TITLE_ID)/exefs
BUILD_DIR   := build

ARCH_FLAGS  := -mcpu=cortex-a57+crc+crypto

COMMON_FLAGS := $(ARCH_FLAGS) -O2 -fPIC -fvisibility=hidden \
                -fno-stack-protector -fno-common -ffreestanding \
                -fno-tree-loop-distribute-patterns \
                -Wall -Wextra -Werror

CXXFLAGS    := $(COMMON_FLAGS) -std=c++20 -fno-exceptions -fno-rtti \
               -fno-threadsafe-statics -fno-use-cxa-atexit -Isrc

ASFLAGS     := $(ARCH_FLAGS) -fPIC -x assembler-with-cpp

LDFLAGS     := $(ARCH_FLAGS) -nostdlib -nodefaultlibs -nostartfiles -shared \
               -Wl,-T,subsdk.ld \
               -Wl,-Bsymbolic \
               -Wl,--hash-style=sysv \
               -Wl,--eh-frame-hdr \
               -Wl,-z,combreloc \
               -Wl,-z,now \
               -Wl,-z,norelro \
               -Wl,-z,noexecstack \
               -Wl,--no-undefined \
               -Wl,--build-id=sha1 \
               -Wl,--version-script=exports.map \
               -Wl,-init=_totk_subsdk_init \
               -Wl,-fini=_totk_subsdk_fini \
               -Wl,-Map,$(BUILD_DIR)/$(TARGET).map

OBJS        := $(BUILD_DIR)/crt0.o \
               $(BUILD_DIR)/neon_strcmp.o \
               $(BUILD_DIR)/rtld_discovery.o \
               $(BUILD_DIR)/hook_main.o

.PHONY: all clean

all: $(TARGET).nso $(STAGE_DIR)/subsdk1

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/crt0.o: src/crt0.S | $(BUILD_DIR)
	$(AS) $(ASFLAGS) -c $< -o $@

$(BUILD_DIR)/neon_strcmp.o: src/neon_strcmp.S | $(BUILD_DIR)
	$(AS) $(ASFLAGS) -c $< -o $@

$(BUILD_DIR)/rtld_discovery.o: src/rtld_discovery.cpp src/rtld_discovery.h src/nvn_types.h src/v100_offsets.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/hook_main.o: src/hook_main.cpp src/nvn_types.h src/rtld_discovery.h src/totk_hook_shared.h src/v100_offsets.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(TARGET).elf: $(OBJS) subsdk.ld exports.map
	$(LD) $(LDFLAGS) $(OBJS) -o $@
	$(SIZE) $@

$(TARGET).nso: $(TARGET).elf
	$(ELF2NSO) $< $@

$(STAGE_DIR)/subsdk1: $(TARGET).nso
	@mkdir -p $(STAGE_DIR)
	cp $< $@

clean:
	rm -rf $(BUILD_DIR) $(TARGET).elf $(TARGET).nso out
