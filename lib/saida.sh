# shellcheck shell=bash
# Mensagens, e as formas de um módulo dizer que pulou, falhou ou deixou algo pendente.

if [[ -t 1 || "${SHT_COR:-}" == 1 ]]; then
    _VERMELHO=$'\e[31m' _VERDE=$'\e[32m' _AMARELO=$'\e[33m' _AZUL=$'\e[1;34m' _FIM=$'\e[0m'
else
    _VERMELHO='' _VERDE='' _AMARELO='' _AZUL='' _FIM=''
fi

titulo() { printf '\n%s== %s ==%s\n' "$_AZUL" "$*" "$_FIM"; }
log()    { printf '%s[ok]%s %s\n' "$_VERDE" "$_FIM" "$*"; }
aviso()  { printf '%s[aviso]%s %s\n' "$_AMARELO" "$_FIM" "$*"; }
erro()   { printf '%s[erro]%s %s\n' "$_VERMELHO" "$_FIM" "$*" >&2; }

falhar() { erro "$*"; exit 1; }

# Encerra o módulo sem erro; o motivo aparece no resumo.
pular() {
    [[ -z "${SHT_MOTIVO:-}" ]] || printf '%s\n' "$*" >"$SHT_MOTIVO"
    exit 10
}

# Algo que a pessoa ainda precisa fazer; aparece no resumo, uma vez só.
pendencia() {
    [[ -n "${SHT_PENDENCIAS:-}" ]] || { aviso "$*"; return 0; }
    grep -qxF -- "$*" "$SHT_PENDENCIAS" 2>/dev/null || printf '%s\n' "$*" >>"$SHT_PENDENCIAS"
}
