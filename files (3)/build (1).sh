#!/usr/bin/env bash
set -euo pipefail

# ─── Конфиг ────────────────────────────────────────────────────────────────
GO_VERSION="1.25.5"
LDFLAGS="-s -w -checklinkname=0"
TRIMPATH="-trimpath"
DIST="dist"

# Версия из git-тега или аргумента
VERSION="${1:-$(git describe --tags --always 2>/dev/null || echo "dev")}"
LDFLAGS="$LDFLAGS -X main.version=$VERSION"

# ─── Цвета ─────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}✓${NC} $*"; }
fail() { echo -e "${RED}✗${NC} $*"; }
info() { echo -e "${YELLOW}→${NC} $*"; }

# ─── Проверка Go ────────────────────────────────────────────────────────────
check_go() {
    if ! command -v go &>/dev/null; then
        echo -e "${RED}Go не найден.${NC} Установи Go $GO_VERSION:"
        echo "  wget https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
        echo "  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz"
        echo "  export PATH=\$PATH:/usr/local/go/bin"
        exit 1
    fi
    local got
    got=$(go version | grep -oP '\d+\.\d+(\.\d+)?')
    info "Go $got (требуется $GO_VERSION)"
}

# ─── Матрица платформ (по скриншоту релиза) ─────────────────────────────────
# Формат: "GOOS/GOARCH[/GOARM][/GOMIPS]"
TARGETS=(
    # Linux
    "linux/386"
    "linux/amd64"
    "linux/arm/7"          # GOARM=7
    "linux/arm64"
    "linux/mips/softfloat"
    "linux/mips64le/softfloat"
    "linux/mipsle/softfloat"
    "linux/riscv64"
    # Windows
    "windows/386"
    "windows/amd64"
    "windows/arm64"
    # Android (требует CGO + NDK)
    "android/arm"
    "android/arm64"
)

# ─── Разбор строки платформы ────────────────────────────────────────────────
parse_target() {
    local target="$1"
    IFS='/' read -r GOOS GOARCH EXTRA <<< "$target"
    GOARM=""
    GOMIPS=""
    CGO_ENABLED=0
    CC_OVERRIDE=""

    case "$GOARCH" in
        arm)
            GOARM="${EXTRA:-7}"
            ;;
        mips|mipsle|mips64le)
            GOMIPS="${EXTRA:-softfloat}"
            ;;
    esac

    if [[ "$GOOS" == "android" ]]; then
        CGO_ENABLED=1
    fi
}

# ─── Суффикс имени файла ────────────────────────────────────────────────────
bin_suffix() {
    local goos="$1" goarch="$2" goarm="$3"
    local name="${goos}-${goarch}"
    [[ -n "$goarm" ]] && name="${goos}-arm"   # linux-arm, не linux-arm-7
    [[ "$goos" == "windows" ]] && name="${name}.exe" || true
    echo "$name"
}

# ─── Android NDK ────────────────────────────────────────────────────────────
setup_android_cc() {
    local goarch="$1"
    local api=21

    if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
        echo -e "${YELLOW}ВНИМАНИЕ:${NC} ANDROID_NDK_HOME не задан — Android-сборки пропускаются."
        echo "  Установи NDK r26d: https://developer.android.com/ndk/downloads"
        echo "  Затем: export ANDROID_NDK_HOME=/path/to/ndk"
        return 1
    fi

    local toolchain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
    case "$goarch" in
        arm64) CC_OVERRIDE="$toolchain/aarch64-linux-android${api}-clang" ;;
        arm)   CC_OVERRIDE="$toolchain/armv7a-linux-androideabi${api}-clang" ;;
        *)     echo "Неподдерживаемая Android arch: $goarch"; return 1 ;;
    esac

    if [[ ! -f "$CC_OVERRIDE" ]]; then
        echo -e "${RED}NDK компилятор не найден:${NC} $CC_OVERRIDE"
        return 1
    fi
    return 0
}

# ─── Сборка одной цели ──────────────────────────────────────────────────────
build_target() {
    local target="$1"
    parse_target "$target"

    local suffix
    suffix=$(bin_suffix "$GOOS" "$GOARCH" "$GOARM")

    local client_out="${DIST}/client-${suffix}"
    local server_out="${DIST}/server-${suffix}"
    local label="${GOOS}/${GOARCH}${GOARM:+/arm${GOARM}}${GOMIPS:+/${GOMIPS}}"

    info "Сборка: $label"

    # Android: нужен CGO + NDK
    if [[ "$GOOS" == "android" ]]; then
        if ! setup_android_cc "$GOARCH"; then
            fail "Пропускаем Android $GOARCH (нет NDK)"
            SKIP_COUNT=$((SKIP_COUNT + 1))
            return 0
        fi
    fi

    local env_prefix=(
        "GOOS=$GOOS"
        "GOARCH=$GOARCH"
        "CGO_ENABLED=$CGO_ENABLED"
    )
    [[ -n "$GOARM"  ]] && env_prefix+=("GOARM=$GOARM")
    [[ -n "$GOMIPS" ]] && env_prefix+=("GOMIPS=$GOMIPS")
    [[ -n "$CC_OVERRIDE" ]] && env_prefix+=("CC=$CC_OVERRIDE")

    local build_cmd=(
        go build
        -ldflags "$LDFLAGS"
        $TRIMPATH
    )

    # Клиент
    if env "${env_prefix[@]}" "${build_cmd[@]}" -o "$client_out" ./client 2>&1; then
        ok "  client → $client_out ($(du -sh "$client_out" | cut -f1))"
    else
        fail "  client build failed: $label"
        FAIL_COUNT=$((FAIL_COUNT + 1))
        return 0
    fi

    # Сервер
    if env "${env_prefix[@]}" "${build_cmd[@]}" -o "$server_out" ./server 2>&1; then
        ok "  server → $server_out ($(du -sh "$server_out" | cut -f1))"
    else
        fail "  server build failed: $label"
        FAIL_COUNT=$((FAIL_COUNT + 1))
        return 0
    fi

    OK_COUNT=$((OK_COUNT + 1))
}

# ─── Контрольные суммы ──────────────────────────────────────────────────────
generate_checksums() {
    info "Генерация SHA256 checksums..."
    cd "$DIST"
    sha256sum -- * > sha256sums.txt
    cd - >/dev/null
    ok "Checksums → $DIST/sha256sums.txt"
}

# ─── Main ───────────────────────────────────────────────────────────────────
main() {
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo " vk-turn-proxy build  •  version: $VERSION"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    check_go
    mkdir -p "$DIST"

    OK_COUNT=0; FAIL_COUNT=0; SKIP_COUNT=0

    for target in "${TARGETS[@]}"; do
        build_target "$target"
        echo
    done

    generate_checksums

    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo -e " ${GREEN}Успешно:${NC} $OK_COUNT  ${RED}Ошибок:${NC} $FAIL_COUNT  ${YELLOW}Пропущено:${NC} $SKIP_COUNT"
    echo " Бинарники: ./$DIST/"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    [[ $FAIL_COUNT -gt 0 ]] && exit 1
    return 0
}

main "$@"
