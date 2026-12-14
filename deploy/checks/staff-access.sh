#!/bin/bash
set -euo pipefail
umask 077

refuse() {
    printf 'O1 refused: %s\n' "$1" >&2
    exit 1
}

mode=${1:?Use host or browser}
: "${O1_ORIGIN:?Set O1_ORIGIN to the exact configured browser origin}"
case "$O1_ORIGIN" in
    http://portsnplugs.localhost:*|https://*) authority=${O1_ORIGIN#*://} ;;
    *) printf 'Use the forwarded localhost origin or the trusted HTTPS origin\n' >&2; exit 2 ;;
esac
if [[ -z "$authority" || "$authority" == *[/?#@]* || "$authority" == *[[:space:]]* ]]; then
    printf 'Set O1_ORIGIN to an origin without credentials, a path, or a query\n' >&2
    exit 2
fi

check_host() {
    : "${O1_SOCKET_DIR:?Set O1_SOCKET_DIR to the deployed Linux socket directory}"
    : "${O1_STAFF_USER:?Set O1_STAFF_USER to an authorized Linux user}"
    : "${O1_OUTSIDER_USER:?Set O1_OUTSIDER_USER to an unrelated Linux user}"
    : "${O1_HUB_CONTAINER:?Set O1_HUB_CONTAINER to the running staff hub}"
    [[ "$(uname -s)" == Linux ]] || refuse 'Run the host check on Linux.'
    [[ "$(id -u "$O1_STAFF_USER")" != 0 && "$(id -u "$O1_OUTSIDER_USER")" != 0 ]] || refuse 'Use two non-root identities.'
    [[ "$(id -u "$O1_STAFF_USER")" != "$(id -u "$O1_OUTSIDER_USER")" ]] || refuse 'Use two distinct identities.'

    socket_path="$O1_SOCKET_DIR/hub.sock"
    [[ -d "$O1_SOCKET_DIR" && ! -L "$O1_SOCKET_DIR" && -S "$socket_path" && ! -L "$socket_path" ]] || refuse 'The socket directory and hub.sock must exist as real paths.'
    [[ "$(stat -c '%a' -- "$O1_SOCKET_DIR")" == 2710 ]] || refuse 'The socket directory must have mode 2710.'
    [[ "$(stat -c '%a' -- "$socket_path")" == 660 ]] || refuse 'hub.sock must have mode 0660.'
    gid=$(stat -c '%g' -- "$O1_SOCKET_DIR")
    [[ "$(stat -c '%g' -- "$socket_path")" == "$gid" ]] || refuse 'The directory and socket must share the staff group.'
    [[ " $(id -G "$O1_STAFF_USER") " == *" $gid "* ]] || refuse 'The authorized identity is missing the staff group.'
    [[ " $(id -G "$O1_OUTSIDER_USER") " != *" $gid "* ]] || refuse 'The outsider identity belongs to the staff group.'
    [[ "$(docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.PublishAllPorts}} {{len .HostConfig.PortBindings}}' \
        "$O1_HUB_CONTAINER")" == 'none false 0' ]] || refuse 'The staff container must have no network or published ports.'

    request=(curl --silent --show-error --fail --max-time 5 --noproxy '*'
        --unix-socket "$socket_path" --header "Host: $authority" http://localhost/readyz)
    ready=$(sudo -n -u "$O1_STAFF_USER" -- "${request[@]}")
    [[ "$ready" == '{"status":"ready"}' ]] || refuse 'The authorized socket request did not return readiness.'

    status=0
    sudo -n -u "$O1_OUTSIDER_USER" -- "${request[@]}" >/dev/null 2>&1 || status=$?
    [[ "$status" == 7 ]] || refuse "The outsider request returned curl status $status. Expected connection refusal (7)."
    ready=$(sudo -n -u "$O1_STAFF_USER" -- "${request[@]}")
    [[ "$ready" == '{"status":"ready"}' ]] || refuse 'The authorized readiness control failed after the outsider request.'
    printf 'Host %s\n' "$(uname -sr)"
    printf 'Staged image %s\n' "$(docker inspect --format '{{.Image}}' "$O1_HUB_CONTAINER")"
    printf 'PASS staff group, protected directory and socket modes, no network or published ports\n'
    printf 'PASS authorized socket readiness and unrelated user connection denial\n'
}

record_browser() {
    : "${O1_OS_VERSION:?Set O1_OS_VERSION to the staff workstation OS and version}"
    : "${O1_BROWSER_VERSION:?Set O1_BROWSER_VERSION to the managed browser name and version}"
    : "${O1_SIGN_IN:?Set O1_SIGN_IN to pass or fail after trying sign-in}"
    : "${O1_EDIT:?Set O1_EDIT to pass or fail after trying an authorized edit}"
    : "${O1_LOGOUT:?Set O1_LOGOUT to pass or fail after trying logout and reloading}"
    for result in "$O1_SIGN_IN" "$O1_EDIT" "$O1_LOGOUT"; do
        [[ "$result" == pass || "$result" == fail ]] || refuse 'Record browser observations using pass or fail.'
    done
    printf 'Owner browser observation on %s with %s\n' "$O1_OS_VERSION" "$O1_BROWSER_VERSION"
    printf 'Sign-in %s\nEditor edit %s\nLogout and reload %s\n' "$O1_SIGN_IN" "$O1_EDIT" "$O1_LOGOUT"
    [[ "$O1_SIGN_IN:$O1_EDIT:$O1_LOGOUT" == pass:pass:pass ]] || refuse 'At least one managed-browser check failed.'
}

case "$mode" in
    host) check=check_host ;;
    browser) check=record_browser ;;
    *) printf 'Use host or browser\n' >&2; exit 2 ;;
esac

checks="$HOME/portsnplugs-checks/3"
mkdir -p "$checks"
evidence=$(mktemp -d "$checks/o1-$mode.XXXXXXXX")
printf 'Evidence %s/result.log\n' "$evidence"
{
    printf 'O1 %s %s\n' "$mode" "$(TZ=America/Los_Angeles date '+%Y-%m-%d %H:%M:%S %Z')"
    printf 'Origin %s\n' "$O1_ORIGIN"
    "$check"
} > "$evidence/result.log" 2>&1
