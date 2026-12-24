#!/bin/bash

sequence_capabilities() {
    local capabilities=(source) phase python=0 node=0 docker=0 compose=0 buildx=0 arm64=0 amd64=0 api=0 chromium=0 firefox=0 port=0 go=0
    for phase in "$@"; do
        case "$phase" in
            checkout|web-deps|web-lint|web-types|image|image-amd64|image-metadata|dependency-license-report-arm64|dependency-license-report-amd64) ;;
            *) python=1 ;;
        esac
        case "$phase" in
            web-deps) node=1 ;;
            image) docker=1; buildx=1; arm64=1 ;;
            image-amd64|image-inputs|dependency-licenses-amd64|dependency-license-report-amd64) docker=1; buildx=1; amd64=1 ;;
            dependency-licenses-arm64|dependency-license-report-arm64) docker=1; buildx=1; arm64=1 ;;
            image-inputs-reproduce) docker=1; buildx=1; arm64=1; amd64=1 ;;
            image-promotion) buildx=1; api=1 ;;
            browser-install) chromium=1 ;;
            firefox-install) firefox=1 ;;
            deploy) compose=1; port=1 ;;
            control-containment|demo|container|container-setup-firefox|container-machine|authenticated-profiles|recovery|export|live|readers|readers-pdu|readers-switch|readers-snmpv3|readers-switch-v3|readers-redfish|readers-bmc|portability) compose=1 ;;
            ipmi-peer-build) go=1 ;;
        esac
    done
    if (( compose )); then docker=1; fi
    if (( python )); then capabilities+=(python-3.13); fi
    if (( node )); then capabilities+=(node-22 npm); fi
    if (( docker )); then capabilities+=(docker); fi
    if (( compose )); then capabilities+=(compose-2.24.4); fi
    if (( buildx )); then capabilities+=(buildx); fi
    if (( arm64 )); then capabilities+=(linux-arm64); fi
    if (( amd64 )); then capabilities+=(linux-amd64); fi
    if (( api )); then capabilities+=(docker-api-1.48); fi
    if (( chromium )); then capabilities+=(chromium-headless-shell); fi
    if (( firefox )); then capabilities+=(firefox); fi
    if (( port )); then capabilities+=(isolated-port-8443); fi
    if (( go )); then capabilities+=(go-1.24); fi
    required="${capabilities[*]}"
}

sequence_cases() {
    local name phase required
    local names=() phases=()
    while [[ "$1" != -- ]]; do
        names+=("$1")
        shift
    done
    shift
    for phase in "$@"; do
        phases+=("$phase")
        if [[ "$phase" == image ]]; then phases+=(image-metadata); fi
    done
    sequence_capabilities "${phases[@]}"
    if [[ " $required " == *" python-3.13 "* ]]; then
        phases=(checkout host-python "${phases[@]:1}")
    fi
    for name in "${names[@]}"; do
        if [[ "$focus" == "$name" ]]; then
            steps=("${phases[@]}")
        fi
        if (( list_cases )); then
            printf '%s\t%s\t%s\n' "${name:-full}" "${phases[*]}" "$required"
        fi
    done
}

select_sequence() {
    sequence_cases '' -- checkout dependency-advisories python-env release-check python-deps image-workflow runtime-policy web-deps image dependency-licenses-image base-image-notices-arm64 dependency-licenses-arm64 image-amd64 dependency-licenses-image-amd64 base-image-notices-amd64 dependency-licenses-amd64 image-inputs image-promotion assets "${portable_phases[@]}" browser-install browser control-browser-build control-browser control-containment demo container firefox-install container-setup-firefox deploy authenticated-profiles recovery export live readers readers-pdu readers-switch readers-snmpv3 readers-switch-v3 readers-redfish readers-bmc portability docs-smoke
    sequence_cases source-check -- checkout
    sequence_cases portable-checks -- checkout python-env python-deps web-deps "${portable_phases[@]}"
    sequence_cases file-sizes -- checkout python-env file-sizes
    sequence_cases hub-lint -- checkout python-env python-deps hub-lint
    sequence_cases hub-types -- checkout python-env python-deps hub-types
    sequence_cases dependency-advisories -- checkout dependency-advisories
    sequence_cases dependency-advisories-policy -- checkout python-env python-deps hub-tests
    sequence_cases web-checks -- checkout web-deps web-lint web-types
    sequence_cases api-contract -- checkout python-env python-deps web-deps api-types
    sequence_cases release-check -- checkout python-env release-check
    sequence_cases bash-statements -- checkout python-env bash-statements
    sequence_cases image-workflow -- checkout python-env python-deps image-workflow
    sequence_cases sequence-validation -- checkout python-env python-deps hub-tests
    sequence_cases sequence-python -- checkout python-env python-deps hub-tests
    sequence_cases runtime-policy -- checkout runtime-policy
    sequence_cases image-metadata -- checkout image
    sequence_cases dependency-licenses dependency-license-evidence -- checkout image dependency-licenses-image base-image-notices-arm64 dependency-licenses-arm64 image-amd64 dependency-licenses-image-amd64 base-image-notices-amd64 dependency-licenses-amd64
    sequence_cases dependency-license-reports -- checkout dependency-license-report-arm64 dependency-license-report-amd64
    sequence_cases published-source-policy -- checkout python-env python-deps hub-tests
    sequence_cases published-sources -- checkout published-sources
    sequence_cases dependency-license-policy -- checkout python-env python-deps hub-tests
    sequence_cases image-inputs -- checkout image image-inputs
    sequence_cases image-promotion -- checkout python-env python-deps image image-promotion
    sequence_cases image-inputs-reproduce -- checkout image-inputs-reproduce
    sequence_cases seed-atomic read-navigation refresh-attribution refresh-metric-identity refresh-identity-history refresh-age refresh-clock-rollback refresh-generation refresh-loss refresh-storage demo-guard demo-settings demo-volume-switch p2-hub auth-reads auth-boundary auth-limit auth-audit-bound auth-availability auth-known-browser auth-known-browser-restart auth-epochs auth-reset-race edit-permissions read-thread edit-demotion edit-revision edit-audit edit-retirement edit-seed binding-suspension schema-upgrade -- checkout python-env python-deps hub-tests
    sequence_cases schema-rollback compat-fixtures audit-legacy restore-legacy audit-hub audit-access audit-action audit-links recovery-hub auth-known-browser-restore auth-attempt-migration backup-plain backup-credentials backup-schema backup-rotation backup-lock backup-sync restore-occupancy recovery-reset restore-schema restore-wal restore-volume-lock restore-backup-lock restore-plain -- checkout python-env python-deps hub-tests
    sequence_cases inventory-export inventory-validation site-settings site-import readiness-hub browser-http-hub accounts-hub -- checkout python-env python-deps hub-tests
    sequence_cases dashboard-control-reads -- checkout python-env python-deps hub-tests
    sequence_cases origin-any origin-exact origin-mutation serve-tls serve-origin serve-init serve-interrupted serve-existing generic-site -- checkout python-env python-deps hub-tests
    sequence_cases setup-first setup-code setup-closed setup-occupied setup-race setup-rotate setup-site -- checkout python-env python-deps hub-tests
    sequence_cases control-authority control-handoff control-recovery control-observations -- checkout python-env python-deps hub-lint hub-types hub-tests
    sequence_cases control-tests -- checkout python-env python-deps web-deps hub-lint hub-types web-lint web-types hub-tests browser-install control-browser-build control-browser
    sequence_cases control-browser -- checkout python-env python-deps web-deps web-lint web-types browser-install control-browser-build control-browser
    sequence_cases control-baseline -- checkout python-env python-deps web-deps api-types image assets control-baseline
    sequence_cases control-containment -- checkout python-env python-deps web-deps hub-tests api-types image assets browser-install control-containment
    sequence_cases machine-auth machine-cache machine-cache-disclosure -- checkout python-env python-deps hub-tests
    sequence_cases machine-lifecycle machine-serving -- checkout python-env python-deps hub-tests image container-machine
    sequence_cases live-profile live-commission live-drift-refusal live-audit-failure live-import live-import-guard live-read live-read-guard live-retire live-transition live-restore live-no-refresh live-audit live-public-data schema-upgrade-v3 -- checkout python-env python-deps hub-tests
    sequence_cases reader-config reader-schedule reader-identity reader-bounds reader-egress reader-discovery reader-restore reader-site-file reader-mapping reader-secrets nut-read nut-commands nut-malformed snmp-client snmpv3-client snmpv3-source pdu-read switch-read switch-same-sample schema-upgrade-reader -- checkout python-env python-deps hub-tests
    sequence_cases bmc-schema bmc-config bmc-secrets redfish-trust redfish-commands redfish-read bmc-node -- checkout python-env python-deps hub-tests
    sequence_cases ipmi-commands ipmi-session ipmi-bounds ipmi-read bmc-detect bmc-generation -- checkout python-env python-deps hub-tests
    sequence_cases live-snapshot -- checkout web-deps image browser-install live
    sequence_cases readers-nut -- checkout image readers
    sequence_cases readers-pdu -- checkout image readers-pdu
    sequence_cases readers-switch -- checkout image readers-switch
    sequence_cases readers-snmpv3 -- checkout image readers-snmpv3
    sequence_cases readers-switch-v3 -- checkout image readers-switch-v3
    sequence_cases readers-redfish -- checkout image readers-redfish
    sequence_cases readers-bmc -- checkout image readers-bmc
    sequence_cases ipmi-qualification -- checkout python-env python-deps hub-tests ipmi-peer-build ipmi-qualification
    sequence_cases browser-theme-image -- checkout python-env python-deps web-deps image assets browser-install browser
    sequence_cases browser-navigation browser-loss browser-edit browser-stale browser-inventory-feedback browser-audit browser-signin browser-settings browser-focus browser-narrow browser-readers browser-bmc browser-readability browser-accounts -- checkout python-env python-deps web-deps web-build browser-install browser
    sequence_cases browser-control-reads -- checkout python-env python-deps web-deps web-build browser-install browser
    sequence_cases demo-runtime -- checkout web-deps image browser-install demo
    sequence_cases container-start container-setup container-browser-http container-browser-upgrade -- checkout web-deps image browser-install container
    sequence_cases container-setup-firefox -- checkout web-deps image firefox-install container-setup-firefox
    sequence_cases deploy -- checkout web-deps image browser-install deploy
    sequence_cases container-tls container-address container-mode container-readiness container-sign-in-limit -- checkout image container
    sequence_cases profile-demo -- checkout web-deps image browser-install authenticated-profiles
    sequence_cases backup-compose -- checkout image recovery
    sequence_cases export-compose -- checkout image export
    sequence_cases portability-demo-dual portability-demo-minimal portability-demo-training -- checkout web-deps image browser-install portability
    sequence_cases portability-site-mismatch portability-transport -- checkout image portability
    sequence_cases docs-smoke -- checkout docs-smoke
}
