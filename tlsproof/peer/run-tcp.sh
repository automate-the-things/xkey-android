#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Part B of the TLS proof (tlsproof/README.md): the phone on the cable against
# the openssl command line of this computer.
#
#   run-tcp.sh [server|client|both] [repeats]   the phone's role, both by default
#   run-tcp.sh --self-test                      openssl against openssl, no phone
#
# With more than one phone connected, set ANDROID_SERIAL. The keys of this end are
# made for this start in a temporary directory and removed with it.
set -euo pipefail

PACKAGE=com.automatethethings.xkey.tlsproof
FILES=/sdcard/Android/data/$PACKAGE/files
# As PartB.SERVER_PORT and PartB.CLIENT_PORT in the app.
SERVER_PORT=47290
CLIENT_PORT=47291
# As Exporters.CHANNEL, SAS and AUTHENTICATOR in the app. openssl prints one label
# for each process and takes no context.
LABELS=(
    'EXPORTER-xkey-link-channel-v1'
    'EXPORTER-xkey-link-sas-v1'
    'EXPORTER-client authenticator handshake context'
    'EXPORTER-server authenticator handshake context'
    'EXPORTER-client authenticator finished key'
    'EXPORTER-server authenticator finished key'
)
LENGTH=32
HYBRID=X25519MLKEM768
RUN_SECONDS=90  # longer than the phone takes to make its next key

stop() {
    echo "run-tcp.sh: $*" >&2
    exit 1
}

usage() { stop "usage: run-tcp.sh [server|client|both] [repeats], or run-tcp.sh --self-test"; }

check_openssl() {
    command -v openssl >/dev/null || stop "openssl is not installed"
    local version help
    version=$(openssl version)
    for tool in s_client s_server; do
        help=$(openssl "$tool" -help 2>&1 </dev/null) || true
        [[ $help == *-keymatexport* ]] || stop "$version: $tool has no -keymatexport"
    done
    [[ $(openssl s_client -help 2>&1 </dev/null) == *-nocommands* ]] ||
        stop "$version: s_client has no -nocommands; OpenSSL 3.5 or later is needed"
    [[ $(openssl list -kem-algorithms 2>/dev/null </dev/null) == *"$HYBRID"* ]] ||
        stop "$version: no hybrid group $HYBRID; OpenSSL 3.5 or later is needed"
    TRACE=()
    # Only a trace shows the group a server took; some builds have none.
    if [[ $(openssl s_server -help 2>&1 </dev/null) == *-trace* ]]; then TRACE=(-trace); fi
}

WORK=
FORWARD=
REVERSE=()
CHILDREN=()

clean_up() {
    local child port
    for child in "${CHILDREN[@]}"; do kill "$child" 2>/dev/null || true; done
    if [[ -n $FORWARD ]]; then adb forward --remove "tcp:$FORWARD" >/dev/null 2>&1 </dev/null || true; fi
    for port in "${REVERSE[@]}"; do adb reverse --remove "tcp:$port" >/dev/null 2>&1 </dev/null || true; done
    if [[ -n $WORK ]]; then rm -r -- "${WORK:?}"; fi
}

make_keys() {
    WORK=$(mktemp -d)
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=tlsproof peer" -days 2 \
        -keyout "${WORK:?}/key.pem" -out "${WORK:?}/cert.pem" 2>/dev/null </dev/null
    PEER_HASH=$(openssl x509 -in "${WORK:?}/cert.pem" -noout -pubkey |
        openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
    # Shared by the client and the servers of this script.
    TLS=(-tls1_3 -groups "$HYBRID:X25519:P-256" -keymatexportlen "$LENGTH")
    OWN_CERT=(-cert "${WORK:?}/cert.pem" -key "${WORK:?}/key.pem")
}

# A client certificate with a chain as long as the one a phone sends for an attested
# key: a root, three intermediates and the leaf, all five sent.
make_chain() {
    local i ca issuer
    for i in 0 1 2 3 4; do
        ca=TRUE
        issuer=()
        if ((i == 4)); then ca=FALSE; fi
        if ((i > 0)); then issuer=(-CA "${WORK:?}/chain$((i - 1)).pem" -CAkey "${WORK:?}/chain$((i - 1)).key"); fi
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=tlsproof chain $i" -days 2 \
            -addext "basicConstraints=critical,CA:$ca" "${issuer[@]}" \
            -keyout "${WORK:?}/chain$i.key" -out "${WORK:?}/chain$i.pem" 2>/dev/null </dev/null
    done
    cat "${WORK:?}"/chain{3,2,1,0}.pem >"${WORK:?}/issuers.pem"
    CHAIN_CERT=(-cert "${WORK:?}/chain4.pem" -key "${WORK:?}/chain4.key" -cert_chain "${WORK:?}/issuers.pem")
}

# A group as openssl prints it, in one of several forms, by the name the app uses.
# A name that is not known here stays as it is; no group is empty.
group_name() {
    local name=${1#ECDH, }
    name=${name%%[, ]*}
    case $name in
        '<NULL>') ;;
        X25519 | ecdh_x25519) echo x25519 ;;
        P-256 | prime256v1 | secp256r1) echo secp256r1 ;;
        P-384 | secp384r1) echo secp384r1 ;;
        *) echo "$name" ;;
    esac
}

# Reads what openssl prints on standard input. When it has printed the exporter
# value it tells it, with the group, to the other end by a line on file $2, which
# is openssl's own standard input. The form is PeerLine in the app. $1 is the label.
# With $3, returns after a line of the other end, which is written to that file.
answer() {
    local label=$1 to=$2 heard=${3:-} line group='' in_hello='' told=''
    while IFS= read -r line; do
        line=${line%$'\r'}
        case $line in
            ACCEPT) group='' in_hello='' ;;
            *'Negotiated TLS1.3 group: '* | *'Temp Key: '*) group=$(group_name "${line##*: }") ;;
            *'ServerHello, Length='*) in_hello=yes ;;
            *'NamedGroup: '*)
                if [[ -n $in_hello ]]; then
                    group=$(group_name "${line##*NamedGroup: }")
                    in_hello=''
                fi
                ;;
            *'Keying material: '*)
                told="peer"$'\t'"$group"$'\t'"$label"$'\t'"0"$'\t'"$LENGTH"$'\t'"${line##*: }"
                printf '%s\n' "$told" >"$to"
                ;;
            peer$'\t'*)
                if [[ -n $heard ]]; then
                    printf '%s\n%s\n' "$told" "$line" >"$heard"
                    return
                fi
                ;;
        esac
    done
}

# One connection to port $1 with label number $2. $3 as in answer(). The arguments
# after it are the options for the client's certificate, by default this end's own.
connect() {
    local label=${LABELS[$2]} pid cert=("${@:4}")
    if ((${#cert[@]} == 0)); then cert=("${OWN_CERT[@]}"); fi
    rm -f -- "${WORK:?}/client.in" "${WORK:?}/client.out"
    mkfifo "${WORK:?}/client.in" "${WORK:?}/client.out"
    # Open for reading and writing, so neither side waits for the other to open it.
    exec 7<>"${WORK:?}/client.in"
    timeout "$RUN_SECONDS" stdbuf -oL openssl s_client -connect "127.0.0.1:$1" "${TLS[@]}" "${cert[@]}" \
        -nocommands -keymatexport "$label" <&7 >"${WORK:?}/client.out" 2>&1 7>&- &
    pid=$!
    answer "$label" "${WORK:?}/client.in" "${3:-}" <"${WORK:?}/client.out"
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    exec 7>&-
}

# A server for each label, on CLIENT_PORT and the ports after it.
start_servers() {
    local i input port tries
    for i in "${!LABELS[@]}"; do
        input=${WORK:?}/server$i.in
        port=$((CLIENT_PORT + i))
        mkfifo "$input" "${WORK:?}/server$i.out"
        # -Verify, in capitals, refuses a client without a certificate. Its number is the
        # greatest depth of the client's chain: a phone sends five certificates for an
        # attested key, and openssl ends a deeper chain with an "unknown ca" alert.
        stdbuf -oL openssl s_server -accept "127.0.0.1:$port" "${TLS[@]}" "${OWN_CERT[@]}" \
            "${TRACE[@]}" -Verify 9 -keymatexport "${LABELS[$i]}" \
            <>"$input" >"${WORK:?}/server$i.out" 2>"${WORK:?}/server$i.err" &
        CHILDREN+=("$!")
        answer "${LABELS[$i]}" "$input" <"${WORK:?}/server$i.out" &
        CHILDREN+=("$!")
        tries=0
        # A connection that is closed at once; the server goes on to the next one.
        until (exec 9<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; do
            tries=$((tries + 1))
            if ((tries > 50)); then
                cat "${WORK:?}/server$i.err" >&2
                stop "openssl s_server did not start on port $port"
            fi
            sleep 0.1
        done
    done
}

# One connection to server number $1 that both ends must describe alike. $2 follows
# the label in the result; the rest are the client's certificate options.
compare() {
    local i=$1 name=${LABELS[$1]}$2 mine theirs
    : >"${WORK:?}/heard"
    connect "$((CLIENT_PORT + i))" "$i" "${WORK:?}/heard" "${@:3}"
    { IFS= read -r mine && IFS= read -r theirs; } <"${WORK:?}/heard" || { mine=none theirs=nothing; }
    if [[ $mine == "$theirs" && $mine == *"$HYBRID"*"${LABELS[$i]}"* ]]; then
        echo "ok: $name"
    else
        echo "FAILED: $name: client \"$mine\", server \"$theirs\"" >&2
        return 1
    fi
}

self_test() {
    local i bad=0
    make_chain
    start_servers
    for i in "${!LABELS[@]}"; do
        compare "$i" '' "${OWN_CERT[@]}" || bad=1
        compare "$i" ', client with a chain of five' "${CHAIN_CERT[@]}" || bad=1
    done
    return "$bad"
}

check_phone() {
    command -v adb >/dev/null || stop "adb is not installed"
    [[ $(adb get-state 2>&1 </dev/null) == device ]] ||
        stop "adb sees no phone, or more than one: connect one, allow debugging on it, or set ANDROID_SERIAL"
    adb shell pm path "$PACKAGE" >/dev/null 2>&1 </dev/null || stop "the test app is not installed: make tlsproof"
}

# The state the app wrote for session $1, empty before it wrote one.
state() {
    local line
    line=$(adb shell cat "$FILES/status.txt" 2>/dev/null </dev/null) || true
    line=${line%$'\r'}
    if [[ $line == "$1 "* ]]; then echo "${line#"$1 "}"; fi
}

ended() { [[ $1 == done* || $1 == ended* ]]; }

# Starts part $1 as session $2 and waits until it listens or runs.
start_app() {
    local extras=(--es part "$1" --es session "$2" --es peer "$PEER_HASH") now='' tries=0
    if [[ -n $REPEATS ]]; then extras+=(--ei repeats "$REPEATS"); fi
    adb shell am start -n "$PACKAGE/.MainActivity" "${extras[@]}" >/dev/null </dev/null
    until now=$(state "$2") && [[ $now == waiting || $now == running ]] || ended "$now"; do
        tries=$((tries + 1))
        ((tries <= 60)) || stop "the app did not start part $1: is the screen unlocked, and no other part running?"
        sleep 1
    done
}

phone_is_server() {
    local session now='' count=0
    session=server-$(date +%s)
    adb forward "tcp:$SERVER_PORT" "tcp:$SERVER_PORT" >/dev/null </dev/null
    FORWARD=$SERVER_PORT
    start_app b-server "$session"
    until now=$(state "$session") && ended "$now"; do
        connect "$SERVER_PORT" "$((count % ${#LABELS[@]}))"
        count=$((count + 1))
        if ((count % 20 == 0)); then echo "phone as TLS server: $count connections"; fi
    done
    echo "phone as TLS server: $now"
}

phone_is_client() {
    local session now='' i
    session=client-$(date +%s)
    start_servers
    for i in "${!LABELS[@]}"; do
        adb reverse "tcp:$((CLIENT_PORT + i))" "tcp:$((CLIENT_PORT + i))" >/dev/null </dev/null
        REVERSE+=("$((CLIENT_PORT + i))")
    done
    start_app b-client "$session"
    echo "phone as TLS client: running"
    until now=$(state "$session") && ended "$now"; do sleep 2; done
    echo "phone as TLS client: $now"
}

role=${1:-both}
REPEATS=${2:-}
[[ -z $REPEATS || $REPEATS =~ ^[1-9][0-9]*$ ]] || usage
case $role in
    server | client | both | --self-test) ;;
    *) usage ;;
esac

check_openssl
trap clean_up EXIT
trap 'exit 130' INT TERM
if [[ $role == --self-test ]]; then
    make_keys
    self_test
    exit
fi
check_phone
make_keys
if [[ $role != client ]]; then phone_is_server; fi
if [[ $role != server ]]; then phone_is_client; fi
name=$(adb shell ls "$FILES" </dev/null | tr -d '\r' | { grep -E '^tlsproof-.*\.jsonl$' || true; })
[[ -n $name && $name != *$'\n'* ]] || stop "expected one result file in $FILES, found: ${name:-none}"
adb pull "$FILES/$name" "$PWD/$name" </dev/null
