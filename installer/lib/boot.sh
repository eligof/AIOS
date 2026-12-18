# shellcheck shell=bash
# boot.sh: the ESP loader.conf, the PCR policy key's size and the Secure Boot setup-mode
# check (spec §6.2 steps 8, 10-11).

# loader_conf: the ESP /loader/loader.conf. Same text as aios_render::loader_conf()
# (a bats test compares the two): the newest cachyos generation boots by default.
loader_conf() {
    printf '%s\n' 'default aios-gen-*-cachyos*' 'timeout 3' 'editor no'
}

# pcr_key_bits: the RSA size of the PCR policy key (code scanning alert #84): 3072, which
# CNSA 1.0 asks for, unless this machine has a TPM that cannot load such a key, which it
# must at every unlock (TPM 2.0 requires RSA 2048 only; tpm2_testparms asks). With no TPM
# yet, 3072. AIOS_TPM_DEVICE overrides /dev/tpmrm0 (tests).
pcr_key_bits() {
    local tpm=${AIOS_TPM_DEVICE:-/dev/tpmrm0}
    if [[ -e $tpm ]] && ! tpm2_testparms -T "device:$tpm" rsa3072 >/dev/null 2>&1; then
        log "this TPM cannot load an RSA 3072 key: the PCR policy key is RSA 2048"
        echo 2048
        return 0
    fi
    echo 3072
}

# sbctl_setup_mode JSON: true if `sbctl status --json` reports Setup Mode.
sbctl_setup_mode() {
    [[ $1 =~ \"setup_mode\"[[:space:]]*:[[:space:]]*true ]]
}
