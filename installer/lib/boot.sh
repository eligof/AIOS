# shellcheck shell=bash
# boot.sh: the ESP loader.conf, the PCR policy key's type and the Secure Boot setup-mode
# check (spec §6.2 steps 8, 10-11).

# loader_conf: the ESP /loader/loader.conf. Same text as aios_render::loader_conf()
# (a bats test compares the two): the newest cachyos generation boots by default.
loader_conf() {
    printf '%s\n' 'default aios-gen-*-cachyos*' 'timeout 3' 'editor no'
}

# pcr_key_type: the type of the PCR policy key, which this machine's TPM must load at every
# unlock (code scanning alerts #84 and #88). rsa3072, CNSA 1.0's minimum RSA size, when the
# TPM can load it, or when there is no TPM yet; else ecc384 (EC P-384, CNSA 1.0's curve)
# when the TPM can load that; else none: the key is RSA 3072 all the same, so every UKI
# still carries a PCR signature, but `aios tpm enroll` refuses this TPM and the disk unlocks
# with its passphrase only. Never RSA 2048, all that TPM 2.0 requires: it is below CNSA 1.0.
# tpm2_testparms asks the TPM. AIOS_TPM_DEVICE overrides /dev/tpmrm0 (tests).
pcr_key_type() {
    local tpm=${AIOS_TPM_DEVICE:-/dev/tpmrm0}
    if [[ ! -e $tpm ]] || tpm2_testparms -T "device:$tpm" rsa3072 >/dev/null 2>&1; then
        echo rsa3072
    elif tpm2_testparms -T "device:$tpm" ecc384 >/dev/null 2>&1; then
        log "this TPM cannot load an RSA 3072 key: the PCR policy key is EC P-384"
        echo ecc384
    else
        log "this TPM can load neither an RSA 3072 nor an EC P-384 key: the PCR policy key is RSA 3072, aios tpm enroll will refuse this TPM, and the disk unlocks with its passphrase only"
        echo none
    fi
}

# sbctl_setup_mode JSON: true if `sbctl status --json` reports Setup Mode.
sbctl_setup_mode() {
    [[ $1 =~ \"setup_mode\"[[:space:]]*:[[:space:]]*true ]]
}
