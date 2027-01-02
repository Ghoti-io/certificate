# Copied from security's Makefile, which was copied from font's, which
# was copied from model's. SUITE, PROJECT,
# the dependency block (security and unicode as well as cutil) and the gates that are
# this library's are the parts that changed. security's constant-time
# gate is not carried over: it drives gsec_equal and the primitives, and
# none of the code that moved is among them.

SUITE := ghoti.io
PROJECT := certificate

BUILD ?= release
MAJOR_VERSION := 0
MINOR_VERSION := 0.0
VERSION_MINOR_ONLY := $(word 1,$(subst ., ,$(MINOR_VERSION)))
VERSION_PATCH_ONLY := $(or $(word 2,$(subst ., ,$(MINOR_VERSION))),0)
VERSION := $(MAJOR_VERSION).$(MINOR_VERSION)

# Names this build everywhere: the .pc file, the install directory, the soname
# and the symbol token. Defaults to the major version. Override for a build
# that wants its own identity: make BRANCH=-dev
BRANCH ?= -$(MAJOR_VERSION)

ifeq ($(BRANCH),-$(MAJOR_VERSION))
VERSION_STRING := $(VERSION)
else
VERSION_STRING := $(VERSION)$(BRANCH)
endif

# override: BRANCH may have come from the command line, and a command-line
# variable otherwise beats a plain assignment. Without it, `make BRANCH=-dev
# BUILD=debug` produced a debug build carrying the release token.
ifeq ($(BUILD),debug)
    override BRANCH := $(BRANCH)-debug
    override VERSION_STRING := $(VERSION_STRING)-debug
endif

# Decided here, before the platform rewrite below. `BUILD := linux/$(BUILD)`
# is a plain assignment, so a command-line BUILD=debug stays "debug" and an
# environment BUILD=debug becomes "linux/debug". Testing it up here is true
# in both cases. Release is -O2 because that is what ships, and the
# constant-time gate builds with these flags so it measures that level.
ifeq ($(BUILD),debug)
OPT_CFLAGS := -O0
else
OPT_CFLAGS := -O2
endif

BASE_NAME := lib$(SUITE)-$(PROJECT)$(BRANCH).so
LIBVER_SYMBOL := $(shell echo "ghotiio_$(PROJECT)$(BRANCH)" | sed 's/[.-]/_/g')
BASE_NAME_PREFIX := lib$(SUITE)-$(PROJECT)$(BRANCH)
SO_NAME := $(BASE_NAME).$(MAJOR_VERSION)
STATIC_TARGET := $(BASE_NAME_PREFIX).a
ENV_VARS :=

# Do not assign PKG_CONFIG_PATH. Make exports an inherited variable with
# whatever value the makefile last gave it, so overwriting it handed every
# sub-make a different path from the parent's.
PKG_CONFIG_PATH_ENV := $(PKG_CONFIG_PATH)

UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S), Linux)
	OS_NAME := Linux
	LIB_EXTENSION := so
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG := -Wl,-soname,$(SO_NAME)
	TARGET := $(SO_NAME).$(MINOR_VERSION)
	EXE_EXTENSION :=
	PC_INSTALL_PATH := /usr/local/share/pkgconfig
	INCLUDE_INSTALL_PATH := /usr/local/include
	LIB_INSTALL_PATH := /usr/local/lib
	PC_INCLUDE_DIR := $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	PC_LIB_DIR := $(LIB_INSTALL_PATH)/$(SUITE)
	override BUILD := linux/$(BUILD)

else ifeq ($(UNAME_S), Darwin)
	OS_NAME := Mac
	LIB_EXTENSION := dylib
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG := -Wl,-install_name,$(BASE_NAME_PREFIX).dylib
	TARGET := $(BASE_NAME_PREFIX).dylib
	EXE_EXTENSION :=
	PC_INSTALL_PATH := /usr/local/share/pkgconfig
	INCLUDE_INSTALL_PATH := /usr/local/include
	LIB_INSTALL_PATH := /usr/local/lib
	PC_INCLUDE_DIR := $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	PC_LIB_DIR := $(LIB_INSTALL_PATH)/$(SUITE)
	override BUILD := mac/$(BUILD)

# TODO(windows): the Windows branches in this file were adapted from
# security's, which were adapted from font's. They have run once, on
# 2026-10-06: the suite's tools/xwin/certificate.sh cross-builds the DLL
# and the archive with them, under a shim that makes the container answer
# MINGW64_NT, and runs every unit test under wine, the root-store enumeration included. That is an imitation of MSYS2
# and wine is not Windows. What has not run: GCERT_API's dllimport arm, since
# the tests link the archive and take the GCERT_STATIC arm; `make install` into
# /mingw64; and a real MSYS2.
else ifeq ($(findstring MINGW32_NT,$(UNAME_S)),MINGW32_NT)
	OS_NAME := Windows
	LIB_EXTENSION := dll
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG = -Wl,--out-implib,$(APP_DIR)/$(BASE_NAME_PREFIX).dll.a
	TARGET := $(BASE_NAME_PREFIX).dll
	EXE_EXTENSION := .exe
	PC_INSTALL_PATH := /mingw32/lib/pkgconfig
	INCLUDE_INSTALL_PATH := /mingw32/include
	LIB_INSTALL_PATH := /mingw32/lib
	BIN_INSTALL_PATH := /mingw32/bin
	PC_INCLUDE_DIR = $(shell cygpath -m $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH))
	PC_LIB_DIR = $(shell cygpath -m $(LIB_INSTALL_PATH)/$(SUITE))
	override BUILD := win32/$(BUILD)

else ifeq ($(findstring MINGW64_NT,$(UNAME_S)),MINGW64_NT)
	OS_NAME := Windows
	LIB_EXTENSION := dll
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG = -Wl,--out-implib,$(APP_DIR)/$(BASE_NAME_PREFIX).dll.a
	TARGET := $(BASE_NAME_PREFIX).dll
	EXE_EXTENSION := .exe
	PC_INSTALL_PATH := /mingw64/lib/pkgconfig
	INCLUDE_INSTALL_PATH := /mingw64/include
	LIB_INSTALL_PATH := /mingw64/lib
	BIN_INSTALL_PATH := /mingw64/bin
	PC_INCLUDE_DIR = $(shell cygpath -m $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH))
	PC_LIB_DIR = $(shell cygpath -m $(LIB_INSTALL_PATH)/$(SUITE))
	override BUILD := win64/$(BUILD)

else
    $(error Unsupported OS: $(UNAME_S))
endif

ifdef PREFIX
INCLUDE_INSTALL_PATH := $(PREFIX)/include
LIB_INSTALL_PATH := $(PREFIX)/lib
BIN_INSTALL_PATH := $(PREFIX)/bin
PC_INSTALL_PATH := $(PREFIX)/share/pkgconfig
ifeq ($(OS_NAME), Windows)
PC_INCLUDE_DIR = $(shell cygpath -m $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH))
PC_LIB_DIR = $(shell cygpath -m $(LIB_INSTALL_PATH)/$(SUITE))
else
PC_INCLUDE_DIR := $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
PC_LIB_DIR := $(LIB_INSTALL_PATH)/$(SUITE)
endif
LDCONF_INSTALL_PATH :=
endif

PKG_CONFIG_LOOKUP_PATH := $(if $(PKG_CONFIG_PATH_ENV),$(PKG_CONFIG_PATH_ENV):)$(PC_INSTALL_PATH)

CXX := g++
CXXFLAGS := -pedantic-errors -Wall -Wextra -Werror -Wno-error=unused-function -Wfatal-errors -std=c++20 -O1 -g $(EXTRA_CXXFLAGS)
CC := cc
# -Wstrict-aliasing=1 and -fstrict-aliasing, named rather than inherited.
# -Wall sets the aliasing warning to level 3, which is silent on the probe
# check-aliasing compiles. An explicit level beats -Wall from either side.
# -fstrict-aliasing is off below -O2 unless named, so a debug or coverage
# tree would otherwise have the warning armed and the assumption off.
# The probe is a pointer parameter stored through a second variable: that
# shape is reported at level 1 and silent at 0, 2, and 3. Do not simplify it
# to `*(int *)&local`, which fires at every level from 1 up and certifies
# nothing. check-aliasing is the measurement.
# Hardening. A crypto library is worth the exploit-mitigation flags the
# distributions have compiled everything else with for a decade, and this one
# shipped without them: no stack protector, lazy binding, no fortified string
# functions. They are probed rather than assumed, because this tree builds with
# GCC and clang on several systems, and each lacks some of them. -U_FORTIFY_SOURCE
# comes first because a distribution compiler may define it already, and a
# redefinition is a diagnostic.
BASE_CFLAGS := -pedantic-errors -Wall -Wextra -Werror -Wfloat-conversion -fstrict-aliasing -Wstrict-aliasing=1 -Wno-error=unused-function -Wfatal-errors -std=c17 $(OPT_CFLAGS) -g

# gcert_flag_ok answers with the flags it was given if this compiler takes them, and
# with nothing if not. It asks the way the library is compiled, because an
# easier question gets a yes that the build then takes back:
#   - with the library's own flags, -Werror among them. Clang takes
#     -fstack-clash-protection for macOS and Windows with only a warning that it
#     did nothing, and that warning would stop the build at its first object;
#   - on a source that includes a C library header. Only those read
#     _FORTIFY_SOURCE, and glibc warns of level 3 under a compiler older than
#     GCC 12, where the answer has to be no for level 2 to be asked about.
# --coverage is left out, since it would write its notes file beside /dev/null.
# The source shows its array to another function, or clang does without it.
# \043 is a number sign: make versions differ on how one is quoted here.
HARDEN_PROBE_CFLAGS := $(BASE_CFLAGS) $(filter-out --coverage -fprofile%,$(EXTRA_CFLAGS))
HARDEN_PROBE_SOURCE := \043include <string.h>\n\
void gcert_harden_seen(char * copy);\n\
void gcert_harden_probe(char * into, const char * from, size_t n);\n\
void gcert_harden_probe(char * into, const char * from, size_t n) {\n\
  char copy[1 << 18];\n  memcpy(copy, from, n);\n  gcert_harden_seen(copy);\n\
  memcpy(into, copy, n);\n}\n
gcert_flag_ok = $(shell printf '$(HARDEN_PROBE_SOURCE)' | \
	$(CC) $(HARDEN_PROBE_CFLAGS) $(1) -x c -c -o /dev/null - >/dev/null 2>&1 && printf '%s' '$(1)')
HARDEN_CFLAGS := $(call gcert_flag_ok,-fstack-protector-strong) \
	$(call gcert_flag_ok,-fstack-clash-protection) \
	$(call gcert_flag_ok,-fcf-protection=full)
# _FORTIFY_SOURCE does nothing at -O0, whatever asked for that (a debug build,
# coverage), and some C libraries warn of it there. A sanitizer checks the C
# library's calls itself, and knows them by their ordinary names.
ifneq ($(lastword $(filter -O%,$(HARDEN_PROBE_CFLAGS))),-O0)
ifeq ($(filter -fsanitize=%,$(HARDEN_PROBE_CFLAGS)),)
HARDEN_CFLAGS += $(or \
	$(call gcert_flag_ok,-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3), \
	$(call gcert_flag_ok,-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2))
endif
endif

CFLAGS := $(BASE_CFLAGS) $(HARDEN_CFLAGS) $(EXTRA_CFLAGS)
ifeq ($(OS_NAME), Windows)
CFLAGS += -DGCERT_STATIC
CXXFLAGS += -DGCERT_STATIC
endif
LIB_CFLAGS := $(CFLAGS) -fvisibility=hidden -DGCERT_BUILD $(EXTRA_CFLAGS)
LDFLAGS := -L /usr/lib -lstdc++ -lm $(EXTRA_LDFLAGS)
ifeq ($(OS_NAME), Linux)
# Full RELRO. Partial is what a bare link gives: the GOT stays writable for
# lazy binding, which is a write target in a process that holds keys.
HARDEN_LDFLAGS := -Wl,-z,relro,-z,now
LDFLAGS += $(HARDEN_LDFLAGS)
endif
ifdef PREFIX
LDFLAGS += -Wl,-rpath,$(LIB_INSTALL_PATH)/$(SUITE)
ifeq ($(OS_NAME), Windows)
export PATH := $(BIN_INSTALL_PATH):$(PATH)
endif
endif

BUILD_DIR := ./build/$(BUILD)
OBJ_DIR := $(BUILD_DIR)/objects
FLAGS_STAMP := $(OBJ_DIR)/.flags
GEN_DIR := $(BUILD_DIR)/generated
APP_DIR := $(BUILD_DIR)/apps

ifeq ($(UNAME_S), Linux)
	LIB_CFLAGS += -fPIC
endif

INCLUDE := -I include/ -I $(GEN_DIR)/

DEPLESS_GOALS := docs docs-pdf clean fuzz-clean cloc help
ifeq ($(filter-out $(DEPLESS_GOALS),$(or $(MAKECMDGOALS),all)),)
SKIP_DEP_CHECK := 1
endif

# The name carries $(BRANCH). ghoti.io-cutil never matches the installed file.
CUTIL_PC ?= ghoti.io-cutil$(BRANCH)
CUTIL_CFLAGS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --cflags $(CUTIL_PC) 2>/dev/null)
CUTIL_LIBS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --libs $(CUTIL_PC) 2>/dev/null)
ifeq ($(strip $(CUTIL_CFLAGS)),)
ifndef SKIP_DEP_CHECK
$(error ghoti.io-cutil was not found by pkg-config. Install it - the suite's install.sh (https://github.com/Ghoti-io/suite) builds and installs every library in dependency order - and pass the same PREFIX here, or point PKG_CONFIG_PATH at the directory holding its .pc file. There is deliberately no sibling-checkout fallback.)
endif
endif
INCLUDE += $(CUTIL_CFLAGS)

# The primitives. The name carries $(BRANCH) for the same reason cutil's does.
SECURITY_PC ?= ghoti.io-security$(BRANCH)
SECURITY_CFLAGS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --cflags $(SECURITY_PC) 2>/dev/null)
SECURITY_LIBS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --libs $(SECURITY_PC) 2>/dev/null)
ifeq ($(strip $(SECURITY_CFLAGS)),)
ifndef SKIP_DEP_CHECK
$(error ghoti.io-security was not found by pkg-config. Install it - the suite's install.sh (https://github.com/Ghoti-io/suite) builds and installs every library in dependency order - and pass the same PREFIX here, or point PKG_CONFIG_PATH at the directory holding its .pc file. There is deliberately no sibling-checkout fallback.)
endif
endif
INCLUDE += $(SECURITY_CFLAGS)

# Normalization and case folding, for comparing names as RFC 5280 section 7.1
# says (src/names/dn.c). The name carries $(BRANCH) for the same reason.
UNICODE_PC ?= ghoti.io-unicode$(BRANCH)
UNICODE_CFLAGS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --cflags $(UNICODE_PC) 2>/dev/null)
UNICODE_LIBS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --libs $(UNICODE_PC) 2>/dev/null)
ifeq ($(strip $(UNICODE_CFLAGS)),)
ifndef SKIP_DEP_CHECK
$(error ghoti.io-unicode was not found by pkg-config. Install it - the suite's install.sh (https://github.com/Ghoti-io/suite) builds and installs every library in dependency order - and pass the same PREFIX here, or point PKG_CONFIG_PATH at the directory holding its .pc file. There is deliberately no sibling-checkout fallback.)
endif
endif
INCLUDE += $(UNICODE_CFLAGS)

# System libraries the archive needs, named AFTER it and after the libraries
# above on a link line: a static import library is searched once, in order
# (the lesson from security's -lbcrypt). crypt32 is where the Windows root
# store is enumerated, in src/trust/system.c.
SYS_LIBS :=
ifeq ($(OS_NAME), Windows)
SYS_LIBS := -lcrypt32
endif

# security's and unicode's own dependency on cutil is in their .pc files, so
# the order here is the order the linker wants: this library, then security
# and unicode, then cutil.
DEP_LIBS := $(SECURITY_LIBS) $(UNICODE_LIBS) $(CUTIL_LIBS) $(SYS_LIBS)

SOURCES := $(shell find src -type f -name '*.c')
LIBOBJECTS := $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(SOURCES))

TESTFLAGS := `PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --libs --cflags gtest`

# coverage clears this: --coverage links the gcov runtime, whose mangle_path
# check-symbols is right to reject in a shipping library.
TEST_GATES ?= check-symbols check-aliasing check-stamps check-secret check-harden \
	check-depfiles check-analyzer check-foundation check-fixture-options check-lifetime-anchors check-fuzz-ub check-sanitizer-build \
	check-ct examples check-example-pkcs8 check-example-cms check-example-revoke

VALGRIND_FLAGS := --leak-check=full --show-leak-kinds=definite,indirect,possible --track-origins=yes --error-exitcode=1 --suppressions=tests/valgrind.supp

TEST_HELPER_SRC := $(wildcard tests/test_helpers.cpp)
TEST_HELPER_OBJ := $(patsubst tests/%.cpp,$(OBJ_DIR)/tests/%.o,$(TEST_HELPER_SRC))

# The archive, not the shared library: a static link resolves hidden symbols.
# --whole-archive because a constructor-registered object would otherwise be
# dropped. The archive is a normal prerequisite of every test, so a clean
# tree builds it; the .so is order-only because check-symbols wants it and
# the tests do not link it.
CERTLIBRARY := -Wl,--whole-archive $(APP_DIR)/$(STATIC_TARGET) -Wl,--no-whole-archive $(DEP_LIBS)

ifeq ($(OS_NAME), Windows)
TEST_LDFLAGS := -Wl,--wrap=__mingw_fprintf
else
TEST_LDFLAGS :=
endif

TEST_PAIRS := $(shell find tests -type f -name 'test_*.cpp' 2>/dev/null | sort | grep -v test_helpers | while read f; do \
	echo "$$f|$$(basename "$$f" .cpp | sed 's/test_/test/; s/^test\([a-z]\)/test\U\1/')"; done)
TEST_SOURCES := $(foreach pair,$(TEST_PAIRS),$(word 1,$(subst |, ,$(pair))))
TEST_NAMES := $(foreach pair,$(TEST_PAIRS),$(word 2,$(subst |, ,$(pair))))
TEST_EXECUTABLES := $(addprefix $(APP_DIR)/,$(addsuffix $(EXE_EXTENSION),$(TEST_NAMES)))

EXAMPLE_SOURCES := $(shell find examples -type f -name '*.c' 2>/dev/null)
EXAMPLES := $(patsubst examples/%.c,$(APP_DIR)/examples/%$(EXE_EXTENSION),$(EXAMPLE_SOURCES))

CERTIFICATE_ROOT := $(CURDIR)
TEST_DATA := $(CURDIR)/tests/data

all: $(APP_DIR)/$(TARGET) $(APP_DIR)/$(STATIC_TARGET) ## Build shared + static libraries

TEST_DEPFILES := $(foreach pair,$(TEST_PAIRS),$(OBJ_DIR)/tests/$(basename $(notdir $(word 1,$(subst |, ,$(pair))))).d)
DEPFILES := $(LIBOBJECTS:.o=.d) $(TEST_HELPER_OBJ:.o=.d) $(TEST_DEPFILES)
-include $(DEPFILES)

LIBVER_GEN := $(GEN_DIR)/ghoti.io/$(PROJECT)/libver_gen.h

.PHONY: force-libver
force-libver:

$(LIBVER_GEN): force-libver
	@if [ -z "$(LIBVER_SYMBOL)" ]; then \
		printf "### LIBVER_SYMBOL is empty ###\n" >&2; \
		printf "Every exported symbol would lose its version namespace.\n" >&2; \
		exit 1; \
	fi
	@mkdir -p $(@D)
	@printf '%s\n' \
		'// Generated by the Makefile on every build. Do not edit.' \
		'#ifndef GHOTI_IO_GCERT_LIBVER_GEN_H' \
		'#define GHOTI_IO_GCERT_LIBVER_GEN_H' \
		'' \
		'/** The symbol namespace for this build, from the Makefile'"'"'s BRANCH. */' \
		'#define GHOTIIO_CERTIFICATE_NAME $(LIBVER_SYMBOL)' \
		'' \
		'/** Human-readable version of this build. */' \
		'#define GHOTIIO_CERTIFICATE_VERSION "$(VERSION_STRING)"' \
		'' \
		'/** The same version as three integers. */' \
		'#define GHOTIIO_CERTIFICATE_VERSION_MAJOR $(MAJOR_VERSION)' \
		'#define GHOTIIO_CERTIFICATE_VERSION_MINOR $(VERSION_MINOR_ONLY)' \
		'#define GHOTIIO_CERTIFICATE_VERSION_PATCH $(VERSION_PATCH_ONLY)' \
		'' \
		'#endif // GHOTI_IO_GCERT_LIBVER_GEN_H' > $@.tmp
	@if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi

$(OBJ_DIR)/%.o: src/%.c $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(LIB_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(APP_DIR)/$(TARGET): $(LIBOBJECTS)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -shared -o $@ $^ $(LDFLAGS) $(DEP_LIBS) $(OS_SPECIFIC_LIBRARY_NAME_FLAG)
ifeq ($(OS_NAME), Linux)
	@ln -f -s $(TARGET) $(APP_DIR)/$(SO_NAME)
	@ln -f -s $(SO_NAME) $(APP_DIR)/$(BASE_NAME)
endif

$(APP_DIR)/$(STATIC_TARGET): $(LIBOBJECTS)
	@mkdir -p $(@D)
	@rm -f $@
	ar rcs $@ $^

ifneq ($(TEST_HELPER_SRC),)
$(TEST_HELPER_OBJ): $(TEST_HELPER_SRC) $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@
endif

$(OBJ_DIR)/tests/%.o: tests/%.cpp $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -Itests -DGCERT_TEST_DATA=\"$(TEST_DATA)\" -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(OBJ_DIR)/tests/%.o: tests/unit/%.cpp $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -Itests -DGCERT_TEST_DATA=\"$(TEST_DATA)\" -c $< -MMD -MP -MF $(@:.o=.d) -o $@

# testMldsa makes ML-DSA verification run out of memory: the linker sends the
# library's calls through the test's wrappers. The symbol names carry security's
# version namespace, so they are read from its header. Linux only: Apple's
# linker has no --wrap, and on Windows the calls go into a DLL and are not the
# linker's to redirect. The test wraps exactly when __linux__ is defined, so a
# Linux link that lost these flags fails instead of skipping.
ifeq ($(OS_NAME), Linux)
MLDSA_HASH := \#
MLDSA_WRAP = $(shell printf '%s\n' '$(MLDSA_HASH)include <ghoti.io/security/mldsa.h>' \
    'wrap gsec_mldsa44_verify gsec_mldsa65_verify gsec_mldsa87_verify' \
    | $(CC) $(INCLUDE) -E -P -x c - | sed -n 's/^wrap //p')
TEST_WRAP_testMldsa = $(addprefix -Xlinker --wrap=,$(MLDSA_WRAP))
endif

define test-executable-rule
TEST_OBJ_$1 := $(OBJ_DIR)/tests/$(basename $(notdir $1)).o

$(APP_DIR)/$2$(EXE_EXTENSION): $$(TEST_OBJ_$1) $(TEST_HELPER_OBJ) \
		$(APP_DIR)/$(STATIC_TARGET) | $(APP_DIR)/$(TARGET)
	@mkdir -p $$(@D)
	$(CXX) $(CXXFLAGS) -o $$@ $$(TEST_OBJ_$1) $(TEST_HELPER_OBJ) $(LDFLAGS) $(TEST_LDFLAGS) $$(TEST_WRAP_$2) $(CERTLIBRARY) $(DEP_LIBS) $(TESTFLAGS)
endef

$(foreach pair,$(TEST_PAIRS),\
	$(eval $(call test-executable-rule,$(word 1,$(subst |, ,$(pair))),$(word 2,$(subst |, ,$(pair))))))

$(APP_DIR)/examples/%$(EXE_EXTENSION): examples/%.c $(APP_DIR)/$(STATIC_TARGET) \
		$(FLAGS_STAMP) | $(APP_DIR)/$(TARGET) $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< $(LDFLAGS) $(CERTLIBRARY) $(DEP_LIBS)

.PHONY: clean cloc docs docs-pdf examples coverage check-symbols check-stamps check-aliasing
.PHONY: check-lifetime-anchors check-container-lifetime check-ct check-example-pkcs8 check-example-cms check-secret check-foundation check-fixture-options check-fuzz-ub check-harden check-depfiles check-sanitizer-build test-tsan
.PHONY: check-analyzer analyze
.PHONY: all install test test-quiet test-asan test-valgrind test-valgrind-quiet test-watch uninstall watch
.PHONY: all-debug install-debug test-debug test-valgrind-debug test-watch-debug uninstall-debug watch-debug
.PHONY: fuzz fuzz-clean
.PHONY: oracle-build oracle-version check-oracle

watch: ## Watch sources and rebuild
	@while true; do \
		make --no-print-directory all; \
		inotifywait -qr -e modify -e create -e delete -e move src include tests Makefile; \
		done

test-watch: ## Watch sources and rerun the tests
	@while true; do \
		make --no-print-directory test; \
		inotifywait -qr -e modify -e create -e delete -e move src include tests Makefile; \
		done

examples: $(APP_DIR)/$(TARGET) $(EXAMPLES) ## Build the examples

TEST_LD_PATH := $(APP_DIR):$(LIB_INSTALL_PATH)/$(SUITE)

check-aliasing: ## Fail if -Wstrict-aliasing is not armed at level 1
	@mkdir -p $(BUILD_DIR)
	@printf 'int gcert_alias_probe(float * f);\nint gcert_alias_probe(float * f) { int * i = (int *)f; *i = 7; return *i; }\n' > $(BUILD_DIR)/alias_probe.c
	@printf 'int gcert_alias_clean(int * i);\nint gcert_alias_clean(int * i) { *i = 7; return *i; }\n' > $(BUILD_DIR)/alias_clean.c
	@probe=$$($(CC) $(CFLAGS) -Wno-error -c $(BUILD_DIR)/alias_probe.c -o $(BUILD_DIR)/alias_probe.o 2>&1); \
	ctl=$$($(CC) $(CFLAGS) -Wno-error -c $(BUILD_DIR)/alias_clean.c -o $(BUILD_DIR)/alias_clean.o 2>&1); ctlrc=$$?; \
	if [ $$ctlrc -ne 0 ]; then \
		printf 'check-aliasing: the control file did not compile, so this gate is measuring nothing:\n%s\n' "$$ctl" >&2; \
		exit 1; \
	fi; \
	if printf '%s' "$$ctl" | grep -q 'strict-aliasing'; then \
		printf 'check-aliasing: the control file drew a strict-aliasing diagnostic, so the probe proves nothing:\n%s\n' "$$ctl" >&2; \
		exit 1; \
	fi; \
	if printf '%s' "$$probe" | grep -q 'strict-aliasing'; then \
		printf 'check-aliasing: the planted violation is reported\n'; \
		exit 0; \
	fi; \
	qout=$$($(CC) -Q --help=warnings $(CFLAGS) 2>/dev/null); qrc=$$?; \
	level=$$(printf '%s' "$$qout" | awk '/-Wstrict-aliasing=</{print $$2}'); \
	if [ $$qrc -ne 0 ] || [ -z "$$level" ]; then \
		printf 'check-aliasing: no diagnostic, and %s reports no -Wstrict-aliasing level. That is a compiler which accepts the option and implements nothing.\n' "$(CC)" >&2; \
	elif [ "$$level" = 1 ]; then \
		printf 'check-aliasing: level 1 is set and the planted store still drew no diagnostic.\n' >&2; \
	else \
		printf 'check-aliasing: CFLAGS resolves to -Wstrict-aliasing=%s; only level 1 reports this probe.\n' "$$level" >&2; \
	fi; \
	exit 1

check-stamps: ## Fail if a compile rule names no flags stamp, or a stamp omits a variable
	@python3 tools/check-stamps.py

# The hardening flags, read back: a probe that stops matching, a flag lost from a
# variable, or one a tool took and did nothing with, all look like flags that
# worked. On Linux:
#
#   what to ask for   is what this compiler and C library can do, found out here
#                     and not taken from HARDEN_CFLAGS, which is what is being
#                     judged: a flag is asked for if, with the library's own
#                     flags, it is accepted and changes the code of one function;
#   the compiler      has to make different code of that function when the flag
#                     is turned off after LIB_CFLAGS, so it was on in them. The
#                     same flags twice have to make the same code;
#   the library       has to have RELRO and BIND_NOW, the canary's failure call,
#                     and a checked copy. The control is that function built with
#                     none of them, where each has to be found missing.
HARDEN_DIR := $(BUILD_DIR)/harden
check-harden: ## Fail if the library was not built and linked with the hardening flags
check-harden: $(APP_DIR)/$(TARGET)
	@if [ -n '$(call gcert_flag_ok,-fgcert-not-a-real-flag)' ]; then \
		printf 'check-harden: the probe accepted a flag that does not exist, so it certifies nothing\n' >&2; \
		exit 1; \
	fi
	@if [ -z '$(strip $(HARDEN_CFLAGS))' ]; then \
		printf 'check-harden: no hardening flag survived the probe on this platform\n' >&2; \
		exit 1; \
	fi
ifeq ($(OS_NAME), Linux)
	@fail() { printf '\033[0;31mcheck-harden: %s\033[0m\n' "$$*" >&2; exit 1; }; \
	command -v readelf >/dev/null 2>&1 || fail 'readelf is required'; \
	mkdir -p $(HARDEN_DIR) && printf '$(HARDEN_PROBE_SOURCE)' > $(HARDEN_DIR)/probe.c || exit 1; \
	base() { $(CC) $(HARDEN_PROBE_CFLAGS) "$$@" -g0 -S -o - $(HARDEN_DIR)/probe.c 2>/dev/null; }; \
	built() { $(CC) $(LIB_CFLAGS) "$$@" -g0 -S -o - $(HARDEN_DIR)/probe.c; }; \
	with=$$(built) && again=$$(built) || fail 'the probe did not compile with LIB_CFLAGS'; \
	[ "$$with" = "$$again" ] || fail 'the same flags made different code, so this certifies nothing'; \
	offs=; wanted='relro now'; \
	judge() { \
		off=$$1; mark=$$2; shift 2; \
		on=$$(base "$$@") && none=$$(base "$$off") && [ "$$on" != "$$none" ] || return 0; \
		offs="$$offs $$off"; wanted="$$wanted$$mark"; \
		without=$$(built "$$off") || fail "the probe did not compile with $$off"; \
		[ "$$with" != "$$without" ] || fail "$$off changes nothing, so what it turns off is not on in LIB_CFLAGS"; \
	}; \
	judge -fno-stack-protector ' canary' -fstack-protector-strong; \
	judge -fno-stack-clash-protection '' -fstack-clash-protection; \
	judge -fcf-protection=none '' -fcf-protection=full; \
	$(if $(filter -fsanitize=%,$(HARDEN_PROBE_CFLAGS)),,judge -U_FORTIFY_SOURCE ' checked-copies' \
		-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2;) \
	missing() { \
		dynamic=$$(readelf -dW "$$1") && segments=$$(readelf -lW "$$1") && \
			symbols=$$(readelf --dyn-syms -W "$$1") || { echo unreadable; return; }; \
		found=; \
		case $$segments in *GNU_RELRO*) found="$$found relro" ;; esac; \
		case $$dynamic in *BIND_NOW*) found="$$found now" ;; esac; \
		case $$symbols in *__stack_chk_fail*) found="$$found canary" ;; esac; \
		case $$symbols in *_chk@*|*"_chk "*) found="$$found checked-copies" ;; esac; \
		lacks=; \
		for property in $$wanted; do \
			case " $$found " in *" $$property "*) ;; *) lacks="$$lacks $$property" ;; esac; \
		done; \
		echo $$lacks; \
	}; \
	$(CC) $(LIB_CFLAGS) $$offs -shared -Wl,-z,norelro,-z,lazy \
		-o $(HARDEN_DIR)/control.so $(HARDEN_DIR)/probe.c || fail 'the control did not build'; \
	control=$$(missing $(HARDEN_DIR)/control.so); \
	[ "$$control" = "$$wanted" ] || \
		fail "built without any of it, the control was found missing only \"$$control\" of \"$$wanted\", so this certifies nothing"; \
	library=$$(missing $(APP_DIR)/$(TARGET)); \
	[ -z "$$library" ] || fail "$(TARGET) is missing: $$library"; \
	printf 'check-harden: the library has %s; each of%s changes the code\n' "$$wanted" "$$offs"
endif
	@printf 'check-harden: %s\n' '$(strip $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS))'

# The fuzz flags must turn undefined behaviour into a failing run. They did
# not: UBSan's default is to print and continue, libFuzzer only fails on a
# crash, and a planted signed overflow in gcert_sha256_update printed its
# diagnostic while the run exited 0 after 270,975 inputs. Every campaign
# recorded up to 2026-09-28 was therefore incapable of failing on UB.
#
# One harness with the overflow in it, built with the flags the fuzzers use,
# and required to exit nonzero. A control harness without the overflow must
# exit 0, because a gate that fails for some other reason - a missing clang,
# a link error - is measuring nothing. Skipped, loudly, when clang is absent;
# there is nothing to gate then. The gate is a target of its own because each
# line of a recipe is a shell of its own: an `exit 0` in the first line ends
# that line, and the ones after it ran without the compiler and failed.
check-fuzz-ub: ## Fail unless the fuzz flags make undefined behaviour a failing run
	@if command -v $(FUZZ_CC) >/dev/null 2>&1 && \
			command -v $(FUZZ_CXX) >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory check-fuzz-ub-run; \
	else \
		printf 'check-fuzz-ub: SKIPPED: it needs %s and %s, so the fuzz flags are not gated here\n' \
			'$(FUZZ_CC)' '$(FUZZ_CXX)' >&2; \
	fi

.PHONY: check-fuzz-ub-run
check-fuzz-ub-run:
	@mkdir -p $(BUILD_DIR)/fuzzub
	@printf '#include <cstddef>\n#include <cstdint>\nextern "C" int LLVMFuzzerTestOneInput(const uint8_t * d, size_t n) {\n  static int v = 0x7ffffff0;\n  if (n > 0) { v += d[0] | 0x10; }\n  return v == 0 ? 0 : 0;\n}\n' > $(BUILD_DIR)/fuzzub/ub.cpp
	@printf '#include <cstddef>\n#include <cstdint>\nextern "C" int LLVMFuzzerTestOneInput(const uint8_t * d, size_t n) {\n  static unsigned v = 0u;\n  if (n > 0) { v += d[0]; }\n  return v == 0u ? 0 : 0;\n}\n' > $(BUILD_DIR)/fuzzub/clean.cpp
	@$(FUZZ_CXX) $(FUZZ_BIN_FLAGS) -std=c++20 -w -o $(BUILD_DIR)/fuzzub/ub \
		$(BUILD_DIR)/fuzzub/ub.cpp 2>/dev/null || { \
		printf 'check-fuzz-ub: the probe did not build, so this gate is measuring nothing\n' >&2; exit 1; }
	@$(FUZZ_CXX) $(FUZZ_BIN_FLAGS) -std=c++20 -w -o $(BUILD_DIR)/fuzzub/clean \
		$(BUILD_DIR)/fuzzub/clean.cpp 2>/dev/null || { \
		printf 'check-fuzz-ub: the control did not build, so this gate is measuring nothing\n' >&2; exit 1; }
	@rm -rf $(BUILD_DIR)/fuzzub/seed && mkdir -p $(BUILD_DIR)/fuzzub/seed
	@printf 'A' > $(BUILD_DIR)/fuzzub/seed/one
	@if ! $(BUILD_DIR)/fuzzub/clean $(BUILD_DIR)/fuzzub/seed -runs=0 \
			-print_final_stats=0 \
			-artifact_prefix=$(BUILD_DIR)/fuzzub/ >/dev/null 2>&1; then \
		printf 'check-fuzz-ub: the control run failed, so a nonzero status proves nothing\n' >&2; \
		exit 1; \
	fi
	@if $(BUILD_DIR)/fuzzub/ub $(BUILD_DIR)/fuzzub/seed -runs=0 \
			-print_final_stats=0 \
			-artifact_prefix=$(BUILD_DIR)/fuzzub/ >/dev/null 2>&1; then \
		printf 'check-fuzz-ub: a planted signed overflow ran to a zero exit. FUZZ_SAN needs -fno-sanitize-recover, or every campaign is unable to fail on UB.\n' >&2; \
		exit 1; \
	fi
	@printf 'check-fuzz-ub: planted undefined behaviour fails the run, and the control does not\n'

# What the pkcs8 example promises about the files and the arguments it is
# given: a private key only its owner can read, also over a file that others
# could, and a digest that is not hexadecimal refused.
EXAMPLE_PKCS8 := $(APP_DIR)/examples/pkcs8$(EXE_EXTENSION)

check-example-pkcs8: $(EXAMPLE_PKCS8)
ifeq ($(OS_NAME), Linux)
	@dir=$(BUILD_DIR)/example-pkcs8; mkdir -p $$dir; \
	run() { LD_LIBRARY_PATH="$(TEST_LD_PATH)" $(EXAMPLE_PKCS8) "$$@"; }; \
	key=tests/data/keys/p256.pk8.pem; \
	: > $$dir/old.der; chmod 644 $$dir/old.der; rm -f $$dir/new.der; \
	for out in $$dir/old.der $$dir/new.der; do \
		(umask 022; run write $$key - $$out) && [ "$$(stat -c %a $$out)" = 600 ] && [ -s $$out ] || { \
			printf 'check-example-pkcs8: %s is not a key its owner alone can read\n' $$out >&2; exit 1; }; \
	done; \
	good=$$(printf '%064d' 7); \
	run sign-digest $$key - 0x0403 $$good >/dev/null || { \
		printf 'check-example-pkcs8: a good digest was not signed\n' >&2; exit 1; }; \
	for bad in "$${good}0" "$$(printf '%063d' 7)g" "$${good%??}0x" "$$good$$good$$good"; do \
		if run sign-digest $$key - 0x0403 "$$bad" >/dev/null 2>&1; then \
			printf 'check-example-pkcs8: signed for the digest %s\n' "$$bad" >&2; exit 1; \
		fi; \
	done; \
	printf 'check-example-pkcs8: keys are written for their owner, and bad hex is refused\n'
else
	@printf 'check-example-pkcs8: SKIPPED (Linux only)\n'
endif

# What the cms example's exit status promises: success only for a signature
# that verifies over intact content with nothing weak about it.
# `revoke past` run as a user would run it, over the fixtures of a check of a
# past instant (tests/data/past): each row is the instant, the line printed,
# the exit status, and the evidence.
EXAMPLE_REVOKE := $(APP_DIR)/examples/revoke$(EXE_EXTENSION)
.PHONY: check-example-revoke
check-example-revoke: $(EXAMPLE_REVOKE)
	@d=tests/data/past; \
	expect() { at=$$1; want=$$2; status=$$3; shift 3; \
		got=$$(LD_LIBRARY_PATH="$(TEST_LD_PATH)" $(EXAMPLE_REVOKE) past "$$at" 1830000000 $$d/ca.der $$d/leaf.der "$$@" 2>/dev/null); \
		rc=$$?; \
		if [ "$$got" != "$$want" ] || [ $$rc -ne $$status ]; then \
			printf 'check-example-revoke: at %s with %s: "%s" (%s), not "%s" (%s)\n' "$$at" "$$*" "$$got" "$$rc" "$$want" "$$status" >&2; \
			exit 1; \
		fi; }; \
	expect 1700000000 'revoked 1 1699833600' 1 --ocsp $$d/revoked-1113-sha256.ocsp; \
	expect 1699747200 'good revoked-later 1 1699833600' 0 --ocsp $$d/revoked-1113-sha256.ocsp; \
	expect 1699747200 'revoked 1 1699574400 weak' 1 --ocsp $$d/revoked-1110-sha1.ocsp; \
	expect 1699747200 'good revoked-later 1 1699833600' 0 --ocsp $$d/revoked-1113-sha256.ocsp --ocsp $$d/revoked-1110-sha1.ocsp; \
	expect 1830000000 'revoked 6 1699833600' 1 --ocsp $$d/hold-sha256.ocsp; \
	expect 1830000000 'good' 0 --ocsp $$d/hold-sha256.ocsp --ocsp $$d/good-sha256.ocsp; \
	expect 1830000000 'good' 0 --ocsp $$d/good-sha256.ocsp; \
	expect 1830000000 'unusable stale' 2 --after-at --ocsp $$d/good-sha256.ocsp; \
	expect 1700000000 'unusable none' 2; \
	expect 1500000000 'invalid-path Verification failed' 2; \
	printf 'check-example-revoke: revoke past answers as the fixtures say\n'

EXAMPLE_CMS := $(APP_DIR)/examples/cms$(EXE_EXTENSION)

check-example-cms: $(EXAMPLE_CMS)
ifeq ($(OS_NAME), Linux)
	@run() { LD_LIBRARY_PATH="$(TEST_LD_PATH)" $(EXAMPLE_CMS) verify "tests/data/cms/$$1" >/dev/null 2>&1; }; \
	run attached.der || { \
		printf 'check-example-cms: a good signature was not accepted\n' >&2; exit 1; }; \
	for weak in md5.der ecsha1.der rsa1024.der bundle.der; do \
		status=0; run $$weak || status=$$?; \
		[ $$status = 1 ] || { \
			printf 'check-example-cms: exit %s for %s, not 1\n' "$$status" "$$weak" >&2; exit 1; }; \
	done; \
	printf 'check-example-cms: weak and unsigned messages do not exit 0\n'
else
	@printf 'check-example-cms: SKIPPED (Linux only)\n'
endif

check-secret: ## Fail if src/, include/ or examples/ call a variable-time compare, a userspace generator or an output function
	@python3 tools/check-secret.py

# PEM carries private keys, so neither direction may branch on, or index by,
# what a character stands for. The source is compiled again, with the library's
# own flags and the marks memcheck reads. The control branches on a secret byte
# and has to be reported.
CT_PEM := $(APP_DIR)/ct-pem$(EXE_EXTENSION)

$(CT_PEM): tools/ct/pem.c src/pem/pem.c src/pem/b64_int.h \
		src/core/out_of_line.h include/ghoti.io/certificate/pem.h $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(LIB_CFLAGS) -DGCERT_CT_TEST -DGCERT_STATIC -Wno-pedantic $(INCLUDE) \
		-o $@ tools/ct/pem.c src/pem/pem.c $(LDFLAGS) $(DEP_LIBS)

ifeq ($(OS_NAME), Linux)
check-ct: $(CT_PEM)
endif

check-ct: ## Fail if PEM coding branches on what it carries, or memcheck cannot tell
ifeq ($(OS_NAME), Linux)
	@out=$$(LD_LIBRARY_PATH="$(TEST_LD_PATH)" valgrind --error-exitcode=1 --leak-check=no $(CT_PEM) 2>&1) || { \
		printf 'check-ct: a branch or an address depends on a secret:\n%s\n' "$$out" >&2; exit 1; }; \
	printf '%s\n' "$$out" | grep -q '^ct-pem: checked$$' || { \
		printf 'check-ct: the PEM cases did not run:\n%s\n' "$$out" >&2; exit 1; }
	@if LD_LIBRARY_PATH="$(TEST_LD_PATH)" valgrind --error-exitcode=1 --leak-check=no $(CT_PEM) leak >/dev/null 2>&1; then \
		printf 'check-ct: a planted secret branch was not reported, so this gate is measuring nothing\n' >&2; \
		exit 1; \
	fi
	@printf 'check-ct: PEM coding is clean, and a planted secret branch is reported\n'
else
	@printf 'check-ct: SKIPPED (Linux only)\n'
endif

check-foundation: ## Fail if the registry, the manifest, or the oracle pins disagree
	@python3 tools/check_foundation.py

check-fixture-options: ## Fail if the revocation fixture script's options change its default output, or do not do what they say
	@bash tools/check-fixture-options.sh

check-lifetime-anchors: ## Fail if a plant of a container safeguard is stale, or a harness starts one without them
	@python3 tools/oracle/lifetime.py --anchors

check-container-lifetime: ## Kill a harness holding a container, require it to go, and plant each safeguard away (needs the oracle image)
	@python3 tools/oracle/lifetime.py --control localhost/ghoti-certificate-oracle-openssl:3.5.7
	@python3 tools/oracle/lifetime.py --plants localhost/ghoti-certificate-oracle-openssl:3.5.7

check-depfiles: ## Fail if an object tree does not track its header dependencies
	@python3 tools/check-depfiles.py

# Static analysis, gated rather than occasional. cppcheck is clean over this
# tree and costs a few seconds, so there is no reason for it to be a thing
# somebody remembers to run. A plant keeps it honest: if cppcheck stops
# reporting an obvious defect - a newer version, a different default, a
# missing binary mistaken for success - the gate says so instead of passing.
#
# `make analyze` is the slower sweep, GCC's -fanalyzer over the same sources.
# It is not in TEST_GATES because it takes minutes rather than seconds.
check-analyzer: $(LIBVER_GEN) ## Fail if cppcheck reports anything, or stops reporting a plant
	@if ! command -v cppcheck >/dev/null 2>&1; then \
		printf 'check-analyzer: no cppcheck, static analysis is not gated\n' >&2; \
		exit 0; \
	fi; \
	mkdir -p $(BUILD_DIR)/analyzer; \
	printf 'int gcert_plant(void);\nint gcert_plant(void) { int * p = 0; return *p; }\n' \
		> $(BUILD_DIR)/analyzer/plant.c; \
	if cppcheck --enable=warning --std=c17 --quiet --error-exitcode=2 \
			$(BUILD_DIR)/analyzer/plant.c >/dev/null 2>&1; then \
		printf 'check-analyzer: cppcheck did not report the planted null dereference, so this gate certifies nothing\n' >&2; \
		exit 1; \
	fi; \
	out=$$(cppcheck --enable=warning,portability --inline-suppr --std=c17 \
		--quiet -I include -I $(BUILD_DIR)/generated src/ 2>&1 \
		| grep -vE 'normalCheckLevelMaxBranches|^\^$$|^$$'); \
	if [ -n "$$out" ]; then \
		printf 'check-analyzer: cppcheck reports:\n%s\n' "$$out" >&2; \
		exit 1; \
	fi; \
	printf 'check-analyzer: cppcheck is clean, and still reports the plant\n'

analyze: $(LIBVER_GEN) ## GCC's -fanalyzer over src/, slower than check-analyzer
	@status=0; \
	for f in $(SOURCES); do \
		out=$$($(CC) -fanalyzer $(LIB_CFLAGS) $(INCLUDE) -c $$f -o /dev/null 2>&1); \
		if [ -n "$$out" ]; then printf '%s\n' "$$out"; status=1; fi; \
	done; \
	if [ $$status -eq 0 ]; then \
		printf 'analyze: -fanalyzer is clean over every source\n'; \
	fi; \
	exit $$status

####################################################################
# Symbols
####################################################################

check-symbols: $(APP_DIR)/$(TARGET) ## Fail if any exported symbol lacks the version namespace
ifeq ($(OS_NAME), Linux)
	@leaked=$$(nm -D --defined-only $(APP_DIR)/$(TARGET) \
		| awk '$$2 ~ /^[TDBR]$$/ {print $$3}' \
		| grep -v '^$(LIBVER_SYMBOL)_' | grep -v '^_' || true); \
	if [ -n "$$leaked" ]; then \
		printf '### Exported symbols missing the $(LIBVER_SYMBOL)_ namespace ###\n%s\n' "$$leaked" >&2; \
		exit 1; \
	fi
	@unexported=$$(find include -name '*.h' -exec awk '/^#if DOXYGEN/{d=1} d==0 && /^[a-z_][A-Za-z0-9_ ]*\**[[:space:]]*gcert_[a-z0-9_]+[[:space:]]*\(/{print FILENAME": "$$0} /^#endif/{d=0}' {} + \
		| grep -vE 'typedef|static inline' || true); \
	if [ -n "$$unexported" ]; then \
		printf '### Public declarations without GCERT_API ###\n%s\n' "$$unexported" >&2; \
		exit 1; \
	fi
	@split=$$(nm -D --undefined-only $(APP_DIR)/$(TARGET) \
		| awk '{print $$2}' | grep '^$(LIBVER_SYMBOL)_' || true); \
	if [ -n "$$split" ]; then \
		printf '### Renamed but undefined - a split symbol ###\n%s\n' "$$split" >&2; \
		exit 1; \
	fi
	@nomacros=$$(find include src -name '*.h' \
		! -name 'libver.h' ! -name 'libver_gen.h' ! -name 'namespace.h' ! -name 'macros.h' \
		-exec grep -L '#include <ghoti.io/certificate/macros.h>' {} + || true); \
	if [ -n "$$nomacros" ]; then \
		printf '### Headers that do not include macros.h ###\n%s\n' "$$nomacros" >&2; \
		exit 1; \
	fi
	@badguards=$$(find include src -name '*.h' -exec awk 'FNR==1{d=0} !d && /^#ifndef/{print $$2; d=1}' {} + \
		| awk '$$1 !~ /^GHOTI_IO_GCERT_/ {print $$1}' || true); \
	if [ -n "$$badguards" ]; then \
		printf '### Include guards with the wrong prefix ###\n%s\n' "$$badguards" >&2; \
		exit 1; \
	fi
	@dupguards=$$(find include src -name '*.h' -exec awk 'FNR==1{d=0} !d && /^#ifndef/{print $$2; d=1}' {} + \
		| sort | uniq -d || true); \
	if [ -n "$$dupguards" ]; then \
		printf '### Headers sharing an include guard ###\n%s\n' "$$dupguards" >&2; \
		exit 1; \
	fi
	@printf 'Every exported symbol carries the %s_ namespace.\n' "$(LIBVER_SYMBOL)"
else
	@printf 'check-symbols: skipped (Linux only)\n'
endif

# The programs are a target beside the gates, not the recipe of `test`: make does not run the recipe of a target one of
# whose prerequisites failed, with -k either, so one failing gate used to leave every test program unrun. With `make -k
# test` the programs now run whatever a gate does, and `test` fails if either does. .WAIT keeps them after the gates under
# -j; a make older than 4.4 takes it for the empty target it is here.
.PHONY: run-tests .WAIT
.WAIT:

test: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) $(TEST_GATES) .WAIT run-tests ## Build and run the tests

run-tests: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES)
	@failed=""; \
	for test_exe in $(TEST_EXECUTABLES); do \
		test_name=$$(basename $$test_exe $(EXE_EXTENSION)); \
		printf '\n### Running %s ###\n\n' "$$test_name"; \
		LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$test_exe --gtest_brief=1 || failed="$$failed $$test_name"; \
	done; \
	if [ -n "$$failed" ]; then printf '\n### Failing suites:%s ###\n' "$$failed" >&2; exit 1; fi

test-quiet: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) ## Run tests, one line per suite
	@total_tests=0; total_passed=0; total_failed=0; total_time=0; failed_suites=""; any_failed=0; \
	printf '\n%-30s %8s %10s %s\n' "Test Suite" "Tests" "Time" "Status"; \
	for test_exe in $(TEST_EXECUTABLES); do \
		test_name=$$(basename $$test_exe $(EXE_EXTENSION)); \
		output=$$(LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$test_exe --gtest_brief=1 2>&1); \
		exit_code=$$?; \
		num_tests=$$(echo "$$output" | grep -oP '\[\s*=+\s*\]\s*\K\d+(?=\s+tests?)' | head -1); \
		time_ms=$$(echo "$$output" | grep -oP '\(\K\d+(?=\s*ms\s*total\))' | head -1); \
		[ -z "$$num_tests" ] && num_tests=0; \
		[ -z "$$time_ms" ] && time_ms=0; \
		total_tests=$$((total_tests + num_tests)); \
		total_time=$$((total_time + time_ms)); \
		if [ $$exit_code -eq 0 ]; then \
			total_passed=$$((total_passed + num_tests)); \
			printf '%-30s %8d %8dms PASS\n' "$$test_name" "$$num_tests" "$$time_ms"; \
		else \
			any_failed=1; \
			failures=$$(echo "$$output" | grep -oP '\[\s*FAILED\s*\]\s*\K\d+' | head -1); \
			[ -z "$$failures" ] && failures=$$num_tests; \
			[ "$$failures" -eq 0 ] && failures=1; \
			total_failed=$$((total_failed + failures)); \
			total_passed=$$((total_passed + num_tests - failures)); \
			printf '%-30s %8d %8dms FAIL (exit %d)\n' "$$test_name" "$$num_tests" "$$time_ms" "$$exit_code"; \
			failed_suites="$$failed_suites\n=== $$test_name FAILURES ===\n$$output\n"; \
		fi; \
	done; \
	if [ $$any_failed -eq 0 ]; then \
		printf '%-30s %8d %6dms PASS\n\n' "TOTAL" "$$total_tests" "$$total_time"; \
	else \
		printf '%-30s %8d %6dms FAIL (%d failed)\n' "TOTAL" "$$total_tests" "$$total_time" "$$total_failed"; \
		printf '%s\n' "$$failed_suites"; \
		exit 1; \
	fi

test-valgrind: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) ## Run the tests under Valgrind
ifeq ($(OS_NAME), Linux)
	@for test_exe in $(TEST_EXECUTABLES); do \
		printf '\n### Valgrind %s ###\n\n' "$$(basename $$test_exe)"; \
		LD_LIBRARY_PATH="$(TEST_LD_PATH)" valgrind $(VALGRIND_FLAGS) $$test_exe --gtest_brief=1 || exit 1; \
	done
else
	@printf 'Valgrind is only available on Linux\n' >&2; exit 1
endif

test-valgrind-quiet: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) ## Valgrind, one line per suite
ifeq ($(OS_NAME), Linux)
	@total_tests=0; total_failed=0; total_time=0; failed_suites=""; \
	printf '\n%-30s %8s %10s %s\n' "Test Suite (Valgrind)" "Tests" "Time" "Status"; \
	for test_exe in $(TEST_EXECUTABLES); do \
		test_name=$$(basename $$test_exe $(EXE_EXTENSION)); \
		output=$$(LD_LIBRARY_PATH="$(TEST_LD_PATH)" valgrind $(VALGRIND_FLAGS) $$test_exe --gtest_brief=1 2>&1); \
		exit_code=$$?; \
		num_tests=$$(echo "$$output" | grep -oP '\[\s*=+\s*\]\s*\K\d+(?=\s+tests?)' | head -1); \
		time_ms=$$(echo "$$output" | grep -oP '\(\K\d+(?=\s*ms\s*total\))' | head -1); \
		[ -z "$$num_tests" ] && num_tests=0; \
		[ -z "$$time_ms" ] && time_ms=0; \
		total_tests=$$((total_tests + num_tests)); \
		total_time=$$((total_time + time_ms)); \
		has_leak=$$(echo "$$output" | grep -c "are definitely lost\|are indirectly lost\|are possibly lost" || true); \
		if [ $$exit_code -eq 0 ] && [ $$has_leak -eq 0 ]; then \
			printf '%-30s %8d %8dms PASS\n' "$$test_name" "$$num_tests" "$$time_ms"; \
		else \
			total_failed=$$((total_failed + 1)); \
			printf '%-30s %8d %8dms FAIL\n' "$$test_name" "$$num_tests" "$$time_ms"; \
			failed_suites="$$failed_suites\n=== $$test_name ===\n$$output\n"; \
		fi; \
	done; \
	if [ $$total_failed -eq 0 ]; then \
		printf '%-30s %8d %6dms PASS\n\n' "TOTAL" "$$total_tests" "$$total_time"; \
	else \
		printf '%-30s %8d %6dms FAIL (%d suites)\n' "TOTAL" "$$total_tests" "$$total_time" "$$total_failed"; \
		printf '%s\n' "$$failed_suites"; \
		exit 1; \
	fi
else
	@printf 'Valgrind is only available on Linux\n' >&2; exit 1
endif

####################################################################
# ASan + UBSan, in their own tree
####################################################################

UBSAN_CHECKS := undefined,float-cast-overflow
ASAN_UBSAN_FLAGS := -fsanitize=address,$(UBSAN_CHECKS) -fno-sanitize-recover=$(UBSAN_CHECKS) -fno-omit-frame-pointer -g -O1
COV_BUILD_DIR := ./build/$(BUILD)-cov
ASAN_BUILD_DIR := ./build/$(BUILD)-asan
ASAN_OBJ_DIR := $(ASAN_BUILD_DIR)/objects
ASAN_FLAGS_STAMP := $(ASAN_OBJ_DIR)/.flags
ASAN_APP_DIR := $(ASAN_BUILD_DIR)/apps
ASAN_LIBOBJECTS := $(patsubst src/%.c,$(ASAN_OBJ_DIR)/%.o,$(SOURCES))
ASAN_DEPFILES := $(ASAN_LIBOBJECTS:.o=.d) \
    $(foreach pair,$(TEST_PAIRS),$(ASAN_OBJ_DIR)/tests/$(basename $(notdir $(word 1,$(subst |, ,$(pair))))).d)
-include $(ASAN_DEPFILES)
ASAN_ARCHIVE := $(ASAN_APP_DIR)/$(STATIC_TARGET)
ASAN_CERTLIBRARY := -Wl,--whole-archive $(ASAN_ARCHIVE) -Wl,--no-whole-archive $(DEP_LIBS)
# A checked copy goes around the interceptor that would report the overflow.
ASAN_CFLAGS := $(CFLAGS) -U_FORTIFY_SOURCE $(ASAN_UBSAN_FLAGS) -DGCERT_BUILD
ASAN_CXXFLAGS := $(CXXFLAGS) $(ASAN_UBSAN_FLAGS)
ASAN_LDFLAGS := $(LDFLAGS) $(ASAN_UBSAN_FLAGS)
ifeq ($(UNAME_S), Linux)
	ASAN_CFLAGS += -fPIC
endif

$(ASAN_OBJ_DIR)/%.o: src/%.c $(ASAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(ASAN_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(ASAN_ARCHIVE): $(ASAN_LIBOBJECTS)
	@mkdir -p $(@D)
	@rm -f $@
	ar rcs $@ $^

$(ASAN_OBJ_DIR)/tests/%.o: tests/%.cpp $(ASAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(ASAN_CXXFLAGS) $(INCLUDE) -Itests -DGCERT_TEST_DATA=\"$(TEST_DATA)\" -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(ASAN_OBJ_DIR)/tests/%.o: tests/unit/%.cpp $(ASAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(ASAN_CXXFLAGS) $(INCLUDE) -Itests -DGCERT_TEST_DATA=\"$(TEST_DATA)\" -c $< -MMD -MP -MF $(@:.o=.d) -o $@

define asan-test-executable-rule
ASAN_TEST_OBJ_$1 := $(ASAN_OBJ_DIR)/tests/$(basename $(notdir $1)).o

$(ASAN_APP_DIR)/$2$(EXE_EXTENSION): $$(ASAN_TEST_OBJ_$1) $(ASAN_ARCHIVE)
	@mkdir -p $$(@D)
	$(CXX) $(ASAN_CXXFLAGS) -o $$@ $$(ASAN_TEST_OBJ_$1) $(ASAN_LDFLAGS) $$(TEST_WRAP_$2) $(ASAN_CERTLIBRARY) $(DEP_LIBS) $(TESTFLAGS)
endef

$(foreach pair,$(TEST_PAIRS),\
	$(eval $(call asan-test-executable-rule,$(word 1,$(subst |, ,$(pair))),$(word 2,$(subst |, ,$(pair))))))

ASAN_TEST_EXECUTABLES := $(addprefix $(ASAN_APP_DIR)/,$(addsuffix $(EXE_EXTENSION),$(TEST_NAMES)))

# The ASan tree is built with its own flags (-O1 and the instrumentation), and
# with -Werror a warning that only those flags raise fails test-asan while
# `make test` passes; that went unseen for a time, because nothing else built
# the tree. So `make test` builds every ASan+UBSan test program, library
# objects and test objects and the link, without running them: running is
# test-asan's job. Linux only, where the sanitizer is part of the toolchain.
check-sanitizer-build: ## Fail if the ASan+UBSan test programs stop building
ifeq ($(OS_NAME), Linux)
check-sanitizer-build: $(ASAN_TEST_EXECUTABLES)
	@printf 'The ASan+UBSan test programs build.\n'
else
	@printf 'check-sanitizer-build: skipped (Linux only)\n'
endif
ASAN_RUNTIME := $(shell $(CC) -print-file-name=libasan.so 2>/dev/null)

test-asan: $(ASAN_TEST_EXECUTABLES) ## Build with ASan+UBSan and run the tests
	@for test_exe in $(ASAN_TEST_EXECUTABLES); do \
		printf '\n### ASan+UBSan %s ###\n\n' "$$(basename $$test_exe)"; \
		LD_PRELOAD="$(ASAN_RUNTIME)$${LD_PRELOAD:+:$$LD_PRELOAD}" \
		LD_LIBRARY_PATH="$(ASAN_APP_DIR):$(LIB_INSTALL_PATH)/$(SUITE)" \
			$$test_exe --gtest_brief=1 || exit 1; \
	done
	@printf '\nASan+UBSan suite clean.\n'

####################################################################
# ThreadSanitizer, in its own tree
####################################################################

# The evidence store is the one object this library shares across threads,
# so the concurrency test is its own program (tests/tsan/), built with the
# library's objects under -fsanitize=thread. The dependencies (cutil,
# security) are not instrumented; cutil's mutex is header-only over pthreads,
# which TSan intercepts, so every lock the store takes is seen.
#
# LD_PRELOAD is cleared, not inherited: the TSan runtime is first in the
# program's own NEEDED list, and a preload from the environment would only
# reach an uninstrumented child. Linux only.
TSAN_SAN_FLAGS := -fsanitize=thread -fno-omit-frame-pointer -g -O1
TSAN_BUILD_DIR := ./build/$(BUILD)-tsan
TSAN_OBJ_DIR := $(TSAN_BUILD_DIR)/objects
TSAN_FLAGS_STAMP := $(TSAN_OBJ_DIR)/.flags
TSAN_APP_DIR := $(TSAN_BUILD_DIR)/apps
TSAN_LIBOBJECTS := $(patsubst src/%.c,$(TSAN_OBJ_DIR)/%.o,$(SOURCES))
TSAN_TEST_NAMES := $(basename $(notdir $(wildcard tests/tsan/tsan_*.cpp)))
TSAN_TEST_BINARIES := $(addprefix $(TSAN_APP_DIR)/,$(addsuffix $(EXE_EXTENSION),$(TSAN_TEST_NAMES)))
TSAN_DEPFILES := $(TSAN_LIBOBJECTS:.o=.d) \
    $(addprefix $(TSAN_OBJ_DIR)/tests/,$(addsuffix .d,$(TSAN_TEST_NAMES)))
-include $(TSAN_DEPFILES)
TSAN_ARCHIVE := $(TSAN_APP_DIR)/$(STATIC_TARGET)
TSAN_CERTLIBRARY := -Wl,--whole-archive $(TSAN_ARCHIVE) -Wl,--no-whole-archive $(DEP_LIBS)
TSAN_CFLAGS := $(CFLAGS) -U_FORTIFY_SOURCE $(TSAN_SAN_FLAGS) -DGCERT_BUILD -fPIC
TSAN_CXXFLAGS := $(CXXFLAGS) $(TSAN_SAN_FLAGS)
TSAN_LDFLAGS := $(LDFLAGS) $(TSAN_SAN_FLAGS) -lpthread

$(TSAN_OBJ_DIR)/%.o: src/%.c $(TSAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(TSAN_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(TSAN_ARCHIVE): $(TSAN_LIBOBJECTS)
	@mkdir -p $(@D)
	@rm -f $@
	ar rcs $@ $^

.SECONDARY: $(addprefix $(TSAN_OBJ_DIR)/tests/,$(addsuffix .o,$(TSAN_TEST_NAMES)))

$(TSAN_OBJ_DIR)/tests/%.o: tests/tsan/%.cpp $(TSAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(TSAN_CXXFLAGS) $(INCLUDE) -Itests -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(TSAN_APP_DIR)/%$(EXE_EXTENSION): $(TSAN_OBJ_DIR)/tests/%.o $(TSAN_ARCHIVE) $(TSAN_FLAGS_STAMP)
	@mkdir -p $(@D)
	$(CXX) $(TSAN_CXXFLAGS) -o $@ $< $(TSAN_LDFLAGS) $(TSAN_CERTLIBRARY) $(DEP_LIBS) $(TESTFLAGS)

test-tsan: ## Build the concurrency tests with ThreadSanitizer and run them (Linux)
ifeq ($(OS_NAME), Linux)
test-tsan: $(TSAN_TEST_BINARIES)
	@for t in $(TSAN_TEST_BINARIES); do \
		printf '\n### TSan %s ###\n\n' "$$(basename $$t)"; \
		env LD_PRELOAD= LD_LIBRARY_PATH="$(LIB_INSTALL_PATH)/$(SUITE)" \
			TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 \
			$$t --gtest_brief=1 || exit 1; \
	done
	@printf '\nTSan suite clean.\n'
else
	@printf 'test-tsan: ThreadSanitizer builds are only supported on Linux\n' >&2; exit 1
endif

####################################################################
# Fuzzing
####################################################################

FUZZ_CC ?= clang
FUZZ_CXX ?= clang++
FUZZ_CC_OK := $(shell which $(FUZZ_CC) 2>/dev/null)
# -fno-sanitize-recover is not optional here. Without it UBSan prints the
# diagnostic and the run continues, libFuzzer sees no crash, and `make fuzz`
# exits 0 with undefined behaviour in the log: a campaign that cannot fail.
# ASan aborts on its own, so only the UBSan half needed saying.
# implicit-conversion is clang's and not GCC's, so it cannot go in
# UBSAN_CHECKS, which the GCC-built ASan tree shares: `-fsanitize=` rejects
# the name outright there. The fuzz tree is clang, so it gets it, probed the
# same way the hardening flags are - a clang without the check must degrade
# rather than fail to build. It catches the narrowing this code does by the
# thousand, all of it currently explicit; four harnesses were run with it
# enabled and reported nothing.
FUZZ_EXTRA := $(shell printf 'int gcert_fuzz_probe(void);\n' | \
	$(FUZZ_CC) -fsanitize=implicit-conversion -x c -c -o /dev/null - \
	>/dev/null 2>&1 && printf '%s' '-fsanitize=implicit-conversion -fno-sanitize-recover=implicit-conversion')
FUZZ_SAN := -fsanitize=address,$(UBSAN_CHECKS) \
    -fno-sanitize-recover=$(UBSAN_CHECKS) $(FUZZ_EXTRA) \
    -fno-omit-frame-pointer -g -O1 -fstrict-aliasing
FUZZ_LIB_FLAGS := $(FUZZ_SAN) -fsanitize=fuzzer-no-link
FUZZ_BIN_FLAGS := $(FUZZ_SAN) -fsanitize=fuzzer
FUZZ_DIR := $(BUILD_DIR)/fuzz
FUZZ_OBJ_DIR := $(FUZZ_DIR)/objects
FUZZ_FLAGS_STAMP := $(FUZZ_OBJ_DIR)/.flags
FUZZ_APP_DIR := $(FUZZ_DIR)/apps
FUZZ_OBJECTS := $(patsubst src/%.c,$(FUZZ_OBJ_DIR)/%.o,$(SOURCES))
FUZZ_CORPUS := tests/fuzz/corpus
FUZZ_TIME ?= 60

FUZZ_DEPFILES := $(patsubst src/%.c,$(FUZZ_OBJ_DIR)/%.d,$(SOURCES))
-include $(FUZZ_DEPFILES)

$(FUZZ_OBJ_DIR)/%.o: src/%.c $(FUZZ_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	@$(FUZZ_CC) $(FUZZ_LIB_FLAGS) -std=c17 -w $(INCLUDE) -DGCERT_BUILD \
		-MMD -MP -MF $(@:.o=.d) -c $< -o $@

define fuzz-rule
fuzz-$2: $$(FUZZ_APP_DIR)/$1 ## Build the $2 fuzzer

$$(FUZZ_APP_DIR)/$1: tests/fuzz/$1.cpp $$(FUZZ_OBJECTS) $$(FUZZ_FLAGS_STAMP) | $(LIBVER_GEN)
	@if [ -z "$$(FUZZ_CC_OK)" ]; then \
		echo "fuzzing requires $$(FUZZ_CXX)"; \
		exit 1; \
	fi
	@mkdir -p $$(@D) $$(FUZZ_CORPUS)/$2
	$$(FUZZ_CXX) $$(FUZZ_BIN_FLAGS) -std=c++20 -w $$(INCLUDE) \
		-o $$@ $$< $$(FUZZ_OBJECTS) $(DEP_LIBS)

fuzz-run-$2: $$(FUZZ_APP_DIR)/$1 ## Run the $2 fuzzer for $$(FUZZ_TIME) seconds
	@mkdir -p $$(FUZZ_CORPUS)/$2
	@LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$(FUZZ_APP_DIR)/$1 $$(FUZZ_CORPUS)/$2 \
		-max_total_time=$$(FUZZ_TIME) -print_final_stats=1
endef

$(eval $(call fuzz-rule,fuzz_der,der))
$(eval $(call fuzz-rule,fuzz_pem,pem))
$(eval $(call fuzz-rule,fuzz_pkcs8,pkcs8))
$(eval $(call fuzz-rule,fuzz_pkcs12,pkcs12))
$(eval $(call fuzz-rule,fuzz_pss,pss))
$(eval $(call fuzz-rule,fuzz_crl,crl))
$(eval $(call fuzz-rule,fuzz_ocsp,ocsp))
$(eval $(call fuzz-rule,fuzz_x509,x509))
$(eval $(call fuzz-rule,fuzz_names,names))
$(eval $(call fuzz-rule,fuzz_identity,identity))
$(eval $(call fuzz-rule,fuzz_trust,trust))
$(eval $(call fuzz-rule,fuzz_chain,chain))
$(eval $(call fuzz-rule,fuzz_cms,cms))
$(eval $(call fuzz-rule,fuzz_envelope,envelope))
$(eval $(call fuzz-rule,fuzz_tsp,tsp))
$(eval $(call fuzz-rule,fuzz_key,key))
$(eval $(call fuzz-rule,fuzz_dn,dn))
$(eval $(call fuzz-rule,fuzz_constraints,constraints))
$(eval $(call fuzz-rule,fuzz_revocation_signed,revocation_signed))

FUZZERS := chain cms constraints crl der dn envelope identity key names ocsp pem pkcs12 pkcs8 \
    pss revocation_signed trust tsp x509

fuzz: $(addprefix fuzz-run-,$(FUZZERS)) ## Build and run every fuzzer

fuzz-clean: ## Remove the fuzz build
	-@rm -rf $(FUZZ_DIR)

####################################################################
# Oracles
####################################################################
# The image is built here. `make test` does not need it: check-foundation
# is the gate that the pin files agree, and it has no engine. check-oracle
# asks the image, and a missing image is a failure - the only caller is
# someone who typed the target.

ORACLE := tools/oracle
ORACLE_RUN := python3 $(ORACLE)/oracle_run.py

# The container engine oracle-build uses.
ORACLE_ENGINE ?= $(or $(GHOTI_CONTAINER_ENGINE),docker)

oracle-build: ## Build the pinned oracle images
	$(ORACLE_ENGINE) build -t localhost/ghoti-certificate-oracle-openssl:3.5.7 		-f $(ORACLE)/containers/openssl/Containerfile 		$(ORACLE)/containers/openssl
	$(ORACLE_ENGINE) build -t localhost/ghoti-certificate-oracle-bc:1.80 \
		-f $(ORACLE)/containers/bouncycastle/Containerfile \
		$(ORACLE)/containers/bouncycastle

oracle-version: ## Print which reference would answer, and fail if none would
	@GHOTI_ORACLE_REQUIRED=1 $(ORACLE_RUN) openssl,bouncycastle -- true

check-oracle: $(APP_DIR)/examples/cms$(EXE_EXTENSION) $(APP_DIR)/examples/x509$(EXE_EXTENSION) 		$(APP_DIR)/examples/pem$(EXE_EXTENSION) 		$(APP_DIR)/examples/pkcs8$(EXE_EXTENSION) 		$(APP_DIR)/examples/pkcs12$(EXE_EXTENSION) 		$(APP_DIR)/examples/crl$(EXE_EXTENSION) 		$(APP_DIR)/examples/ocsp$(EXE_EXTENSION) 		$(APP_DIR)/examples/der$(EXE_EXTENSION) \
		$(APP_DIR)/examples/names$(EXE_EXTENSION) \
		$(APP_DIR)/examples/chain$(EXE_EXTENSION) \
		$(APP_DIR)/examples/signature$(EXE_EXTENSION) \
		$(APP_DIR)/examples/issue$(EXE_EXTENSION) \
		$(APP_DIR)/examples/revoke$(EXE_EXTENSION) \
		$(APP_DIR)/examples/envelope$(EXE_EXTENSION) \
		$(APP_DIR)/examples/timestamp$(EXE_EXTENSION) \
		$(APP_DIR)/testCrl$(EXE_EXTENSION) ## Fail if a reference and this library disagree
	@GHOTI_ORACLE_REQUIRED=1 	GCERT_CMS_BIN="$(APP_DIR)/examples/cms$(EXE_EXTENSION)" \
		GCERT_ENVELOPE_BIN="$(APP_DIR)/examples/envelope$(EXE_EXTENSION)" \
		GCERT_TSP_BIN="$(APP_DIR)/examples/timestamp$(EXE_EXTENSION)" 		GCERT_X509_BIN="$(APP_DIR)/examples/x509$(EXE_EXTENSION)" 		GCERT_PEM_BIN="$(APP_DIR)/examples/pem$(EXE_EXTENSION)" 		GCERT_PKCS8_BIN="$(APP_DIR)/examples/pkcs8$(EXE_EXTENSION)" 		GCERT_PKCS12_BIN="$(APP_DIR)/examples/pkcs12$(EXE_EXTENSION)" 		GCERT_CRL_BIN="$(APP_DIR)/examples/crl$(EXE_EXTENSION)" 		GCERT_OCSP_BIN="$(APP_DIR)/examples/ocsp$(EXE_EXTENSION)" 		GCERT_DER_BIN="$(APP_DIR)/examples/der$(EXE_EXTENSION)" \
		GCERT_NAMES_BIN="$(APP_DIR)/examples/names$(EXE_EXTENSION)" \
		GCERT_CHAIN_BIN="$(APP_DIR)/examples/chain$(EXE_EXTENSION)" \
		GCERT_SIGNATURE_BIN="$(APP_DIR)/examples/signature$(EXE_EXTENSION)" \
		GCERT_ISSUE_BIN="$(APP_DIR)/examples/issue$(EXE_EXTENSION)" \
		GCERT_REVOKE_BIN="$(APP_DIR)/examples/revoke$(EXE_EXTENSION)" \
		GCERT_CRL_POPULATION_BIN="$(APP_DIR)/testCrl$(EXE_EXTENSION)" \
				$(ORACLE_RUN) openssl,bouncycastle -- python3 $(ORACLE)/openssl_kat.py


####################################################################
# Install
####################################################################

LDCONF_INSTALL_PATH ?= /etc/ld.so.conf.d
PC_REQUIRES := $(CUTIL_PC) $(SECURITY_PC) $(UNICODE_PC)
PKGCONFIG_INSTALL_PATH ?= $(PC_INSTALL_PATH)

install: all ## Install the library
	@mkdir -p $(LIB_INSTALL_PATH)/$(SUITE)
ifeq ($(OS_NAME), Linux)
	@cp $(APP_DIR)/$(TARGET) $(LIB_INSTALL_PATH)/$(SUITE)/
	@ln -f -s $(TARGET) $(LIB_INSTALL_PATH)/$(SUITE)/$(SO_NAME)
	@ln -f -s $(SO_NAME) $(LIB_INSTALL_PATH)/$(SUITE)/$(BASE_NAME)
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then mkdir -p $(LDCONF_INSTALL_PATH); fi
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then echo "$(LIB_INSTALL_PATH)/$(SUITE)" > $(LDCONF_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).conf; fi
endif
ifeq ($(OS_NAME), Windows)
	@mkdir -p $(BIN_INSTALL_PATH) $(LIB_INSTALL_PATH)/$(SUITE)
	@cp $(APP_DIR)/$(TARGET).a $(LIB_INSTALL_PATH)/$(SUITE)/
	@cp $(APP_DIR)/$(TARGET) $(BIN_INSTALL_PATH)/
endif
	@rm -rf $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	@mkdir -p $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	@if [ -d include/ghoti.io ]; then \
		cp -r include/ghoti.io $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)/ ; \
	fi
	@if [ -d $(GEN_DIR)/ghoti.io ]; then \
		cp -r $(GEN_DIR)/ghoti.io $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)/ ; \
	fi
	@mkdir -p $(PKGCONFIG_INSTALL_PATH)
	@cat pkgconfig/$(SUITE)-$(PROJECT).pc | sed 's/(SUITE)/$(SUITE)/g; s/(PROJECT)/$(PROJECT)/g; s/(BRANCH)/$(BRANCH)/g; s/(VERSION)/$(VERSION)/g; s|(PC_LIB_DIR)|$(PC_LIB_DIR)|g; s|(PC_INCLUDE_DIR)|$(PC_INCLUDE_DIR)|g; s|(REQUIRES)|$(PC_REQUIRES)|g' > $(PKGCONFIG_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).pc
ifeq ($(OS_NAME), Linux)
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then ldconfig >> /dev/null 2>&1; fi
endif
	@echo "Ghoti.io $(PROJECT)$(BRANCH) installed"

uninstall: ## Delete the installed files
ifeq ($(OS_NAME), Linux)
	@rm -f $(LIB_INSTALL_PATH)/$(SUITE)/$(BASE_NAME)*
	@rm -f $(LDCONF_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).conf
endif
ifeq ($(OS_NAME), Windows)
	@rm -f $(LIB_INSTALL_PATH)/$(SUITE)/$(TARGET).a
	@rm -f $(BIN_INSTALL_PATH)/$(TARGET)
endif
	@rm -rf $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	@rm -f $(PKGCONFIG_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).pc
ifeq ($(OS_NAME), Linux)
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then ldconfig >> /dev/null 2>&1; fi
endif
	@echo "Ghoti.io $(PROJECT)$(BRANCH) has been uninstalled"

debug: ## Build in DEBUG mode
	make all BUILD=debug

install-debug: ## Install the DEBUG library
	make install BUILD=debug

uninstall-debug: ## Uninstall the DEBUG library
	make uninstall BUILD=debug

test-debug: ## Run the tests in DEBUG mode
	make test BUILD=debug

test-valgrind-debug: ## Valgrind in DEBUG mode
	make test-valgrind BUILD=debug

watch-debug: ## Watch and rebuild in DEBUG mode
	make watch BUILD=debug

test-watch-debug: ## Watch and test in DEBUG mode
	make test-watch BUILD=debug

docs: ## Generate documentation under docs/
	doxygen

docs-pdf: docs ## Generate the PDF manual
	cd ./docs/latex/ && make
	mv -f ./docs/latex/refman.pdf ./docs/$(SUITE)-$(PROJECT)$(BRANCH)-docs.pdf

cloc: ## Count the lines of code used in the project
	cloc src include tests Makefile

coverage: ## Build instrumented, run the tests, and report line coverage
	@rm -rf $(COV_BUILD_DIR)/objects/*.gcda \
		$(COV_BUILD_DIR)/objects/*/*.gcda 2> /dev/null || true
	@status=0; \
	$(MAKE) --no-print-directory test TEST_GATES= \
		BUILD_DIR=$(COV_BUILD_DIR) \
		EXTRA_CFLAGS="--coverage -O0 -fprofile-update=atomic" \
		EXTRA_LDFLAGS="--coverage" > /dev/null || status=$$?; \
	if [ $$status -eq 0 ]; then \
		tools/coverage.sh $(COV_BUILD_DIR)/objects || status=$$?; \
	else \
		printf 'coverage: the instrumented test run failed; no report\n' >&2; \
	fi; \
	exit $$status

clean: ## Remove the build directories
	-@rm -rf ./build

help: ## Display this help
	@grep -E '^[ a-zA-Z_-]+:.*?## .*$$' Makefile | sort | sed 's/\([^:]*\):.*## \(.*\)/\1:\2/' | awk -F: '{printf "%-22s %s\n", $$1, $$2}'

####################################################################
# Flag stamps. At the end so they are not the default goal, and so the
# directories they name have already been assigned.
####################################################################

.PHONY: force-flags

$(FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(CC) $(CXX) $(LIB_CFLAGS) $(CFLAGS) $(CXXFLAGS) $(LDFLAGS) $(INCLUDE) $(TEST_DATA) $(CERTLIBRARY) $(DEP_LIBS) $(TESTFLAGS) $(TEST_LDFLAGS) $(OS_SPECIFIC_LIBRARY_NAME_FLAG)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

$(ASAN_FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(CC) $(CXX) $(ASAN_CFLAGS) $(ASAN_CXXFLAGS) $(ASAN_LDFLAGS) $(INCLUDE) $(TEST_DATA) $(ASAN_CERTLIBRARY) $(DEP_LIBS) $(TESTFLAGS)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

$(TSAN_FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(CC) $(CXX) $(TSAN_CFLAGS) $(TSAN_CXXFLAGS) $(TSAN_LDFLAGS) $(INCLUDE) $(TSAN_CERTLIBRARY) $(DEP_LIBS) $(TESTFLAGS)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

$(FUZZ_FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(FUZZ_CC) $(FUZZ_CXX) $(FUZZ_SAN) $(FUZZ_LIB_FLAGS) $(FUZZ_BIN_FLAGS) $(INCLUDE) $(DEP_LIBS)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@
