#!/usr/bin/env bash
# Security Hardening Toolkit: segurança mínima, de fácil acesso, para Linux.
# Leia antes de rodar, e comece por:  ./install.sh --dry-run
set -euo pipefail
umask 022   # com uma máscara mais fechada, os programas e a configuração ficariam ilegíveis

AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for _lib in saida acoes sistema pacotes etckeeper legado modulos; do
    # shellcheck source=/dev/null
    . "$AQUI/lib/$_lib.sh"
done

ajuda() {
    cat <<'FIM'
uso: ./install.sh [opções]

  --dry-run      mostra o que seria feito, sem alterar nada (não precisa de root)
  --yes          aceita os módulos padrão sem perguntar
  --so A,B       roda só os módulos citados
  --listar       mostra os módulos e sai
  --ajuda        mostra esta ajuda

Rode com a sua conta comum: o script pede sudo quando precisa.
FIM
}

erro_de_uso() { erro "$1"; ajuda >&2; exit 2; }

# ---------------------------------------------------------------- opções
SHT_SIMULAR="${SHT_SIMULAR:-0}"; sem_perguntar=0; pedidos=''; listar=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)          SHT_SIMULAR=1 ;;
        --yes|-y)           sem_perguntar=1 ;;
        --so)               [[ -n "${2:-}" ]] || erro_de_uso "--so precisa dos nomes dos módulos."
                            pedidos="$2"; shift ;;
        --listar)           listar=1 ;;
        --ajuda|--help|-h)  ajuda; exit 0 ;;
        *)                  erro_de_uso "Opção desconhecida: $1" ;;
    esac
    shift
done
export SHT_SIMULAR

mapfile -t disponiveis < <(modulos_disponiveis)
if ((listar)); then
    for m in "${disponiveis[@]}"; do
        printf '%-10s %-11s %s\n' "$m" "$(modulo_campo "$m" MODULO_PADRAO)" "$(modulo_campo "$m" MODULO_DESCRICAO)"
    done
    exit 0
fi

escolhidos=()
if [[ -n "$pedidos" ]]; then
    IFS=',' read -ra lista <<<"$pedidos"
    for m in "${lista[@]}"; do
        [[ " ${disponiveis[*]} " == *" $m "* ]] || erro_de_uso "Módulo desconhecido: $m"
    done
    # Mantém a ordem certa, não a ordem digitada.
    for m in "${disponiveis[@]}"; do
        if [[ ",$pedidos," == *",$m,"* ]]; then escolhidos+=("$m"); fi
    done
else
    for m in "${disponiveis[@]}"; do
        if [[ "$(modulo_campo "$m" MODULO_PADRAO)" != desligado ]]; then escolhidos+=("$m"); fi
    done
fi

# --------------------------------------------------------------- sistema
familia=$(detectar_familia) \
    || falhar "Sistema não suportado: $(nome_do_sistema). Funciona nas famílias Debian, Fedora, Arch e openSUSE."
gerenciador=$(gerenciador_da_familia "$familia")
command -v "$gerenciador" >/dev/null || falhar "Não encontrei o '$gerenciador', esperado na família $familia."
if motivo=$(motivo_nao_suportado); then falhar "Não dá para instalar: $motivo."; fi
resolver_usuario
carregar_familia "$familia"

# --------------------------------------------------------------- escolha
menu() {
    local resposta i m marca
    while :; do
        printf '\nMódulos para instalar:\n'
        for i in "${!disponiveis[@]}"; do
            m="${disponiveis[$i]}"; marca=' '
            [[ " ${escolhidos[*]} " == *" $m "* ]] && marca=x
            printf '  %d [%s] %-10s %s\n' "$((i + 1))" "$marca" "$m" "$(modulo_campo "$m" MODULO_DESCRICAO)"
        done
        read -rp "Número marca ou desmarca, Enter instala, q sai: " resposta || resposta=q
        case "$resposta" in
            '')      return 0 ;;
            q|Q)     echo "Nada foi alterado."; exit 0 ;;
            *[!0-9]*) echo "Digite um número da lista." ;;
            *)       ((10#$resposta >= 1 && 10#$resposta <= ${#disponiveis[@]})) || { echo "Digite um número da lista."; continue; }
                     alternar "${disponiveis[$((10#$resposta - 1))]}" ;;
        esac
    done
}

alternar() {
    local m antes=" ${escolhidos[*]} "
    escolhidos=()
    for m in "${disponiveis[@]}"; do
        if [[ "$m" == "$1" ]]; then
            if [[ "$antes" != *" $m "* ]]; then escolhidos+=("$m"); fi
        elif [[ "$antes" == *" $m "* ]]; then
            escolhidos+=("$m")
        fi
    done
}

if ! ((sem_perguntar)) && ! simulando; then
    [[ -t 0 ]] || erro_de_uso "Sem terminal para perguntar. Use --yes para aceitar os padrões."
    menu
fi
[[ ${#escolhidos[@]} -gt 0 ]] || { echo "Nenhum módulo escolhido. Nada foi alterado."; exit 0; }

# ------------------------------------------------- restos dos scripts antigos
# SHT_LEGADO traz a resposta dada antes do sudo: 1 remove, 0 mantém.
antigos=$(legado_listar)
if [[ -n "$antigos" && -z "${SHT_LEGADO:-}" ]]; then
    printf '\nEncontrei itens dos scripts antigos:\n'
    sai=0
    while IFS='|' read -r modulo caminho texto; do
        if [[ "$modulo" == sempre || " ${escolhidos[*]} " == *" $modulo "* ]]; then
            destino='será removido'; sai=1
        else
            destino="fica, porque o módulo $modulo não foi escolhido"
        fi
        printf '  %s (%s): %s\n' "$caminho" "$texto" "$destino"
    done <<<"$antigos"
    SHT_LEGADO=1
    if ((sai)) && ! ((sem_perguntar)) && ! simulando; then
        read -rp "Remover os marcados para remoção? Uma cópia é guardada. [S/n] " resposta || resposta=n
        case "$resposta" in [nN]*) SHT_LEGADO=0 ;; esac
    fi
fi

# ------------------------------------------------------------------ root
# Nos testes, SHT_RAIZ aponta para uma pasta temporária e root não é necessário.
if [[ $EUID -ne 0 && -z "${SHT_RAIZ:-}" ]] && ! simulando; then
    command -v sudo >/dev/null || falhar "Preciso do sudo para instalar."
    selecao=$(IFS=,; echo "${escolhidos[*]}")
    # A conexão SSH vai por 'env': o sudo limpa o ambiente, e --preserve-env pode ser proibido.
    exec sudo -- env \
        SHT_SSH_CONNECTION="${SSH_CONNECTION:-}" \
        SHT_USUARIO="$USUARIO_ALVO" \
        SHT_LEGADO="${SHT_LEGADO:-}" \
        bash "$AQUI/install.sh" --so "$selecao" --yes
fi

# ------------------------------------------------------------------- log
if [[ -t 1 ]]; then export SHT_COR=1; fi
exec 3>&1 4>&2
pid_log=''
if ! simulando; then
    pasta_log="${SHT_RAIZ:-}/var/log/secops"
    mkdir -p "$pasta_log"; chmod 700 "$pasta_log"
    arquivo_log="$pasta_log/instalacao-$(date +%Y-%m-%d_%H-%M-%S).log"
    install -m 600 /dev/null "$arquivo_log"
    # O log ignora Ctrl+C, para o resumo ainda sair depois dele.
    exec > >(trap '' INT; exec tee >(sed -u 's/\x1b\[[0-9;]*m//g' >>"$arquivo_log")) 2>&1
    pid_log=$!
fi

# -------------------------------------------------------------- execução
SHT_TMP=$(mktemp -d)
export SHT_MOTIVO="$SHT_TMP/motivo" SHT_PENDENCIAS="$SHT_TMP/pendencias"
: >"$SHT_PENDENCIAS"
resultados=(); prontos=(); houve_falha=0; interrompido=0

# shellcheck disable=SC2317  # chamada pelo trap
encerrar() {
    local rc=$?
    trap - EXIT; trap '' INT
    if [[ ${#resultados[@]} -gt 0 ]]; then
        titulo "Resumo"
        printf '  %s\n' "${resultados[@]}"
    fi
    if [[ -s "$SHT_PENDENCIAS" ]]; then
        printf '\nFalta você fazer:\n'; sed 's/^/  - /' "$SHT_PENDENCIAS"
    fi
    if simulando; then
        printf '\nSimulação: nada foi alterado.\n'
        [[ $EUID -eq 0 ]] || echo "Sem root, parte do estado atual não aparece. Para ver tudo: sudo ./install.sh --dry-run"
    else
        printf '\nLog: %s\n' "${arquivo_log#"${SHT_RAIZ:-}"}"
    fi
    rm -rf "$SHT_TMP"
    exec 1>&3 2>&4
    [[ -z "$pid_log" ]] || wait "$pid_log" 2>/dev/null || true
    exit "$rc"
}
trap encerrar EXIT
trap 'interrompido=1' INT

familia_atualizar || aviso "Não consegui atualizar a lista de pacotes; sigo com a que existe."
etckeeper_iniciar || falhar "Sem guardar o estado atual de /etc eu não altero nada. Instalação interrompida."
((interrompido)) && exit 130

for m in "${escolhidos[@]}"; do
    titulo "$m"
    : >"$SHT_MOTIVO"; rc=0
    rodar_modulo "$m" || rc=$?
    if ((interrompido)); then rc=130; fi
    if ((rc == 0)); then prontos+=("$m"); fi
    case "$rc" in
        0)   if simulando; then resultados+=("$m: simulado"); else resultados+=("$m: feito"); fi ;;
        10)  resultados+=("$m: pulado ($(<"$SHT_MOTIVO"))") ;;
        130) resultados+=("$m: interrompido"); interrompido=1; break ;;
        *)   resultados+=("$m: falhou (veja as mensagens acima)"); houve_falha=1 ;;
    esac
done

if ! ((interrompido)) && [[ -n "$antigos" && "$SHT_LEGADO" == 1 ]]; then legado_substituir "${prontos[@]}"; fi
etckeeper_salvar "security-hardening-toolkit: ${escolhidos[*]}" || houve_falha=1
((interrompido)) && exit 130
exit "$houve_falha"
