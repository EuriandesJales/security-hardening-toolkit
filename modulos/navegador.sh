# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Navegador Brave, que já bloqueia anúncios e rastreadores, com o Bitwarden para senhas"
MODULO_PADRAO=ligado

_BRAVE_RPM=https://brave-browser-rpm-release.s3.brave.com
_BRAVE_APT=https://brave-browser-apt-release.s3.brave.com

_repositorio_rpm() {
    gravar_arquivo "$1" <<FIM
[brave-browser]
name=Brave Browser
enabled=1
gpgcheck=1
gpgkey=$_BRAVE_RPM/brave-core.asc
baseurl=$_BRAVE_RPM/\$basearch
FIM
}

# Repositórios oficiais do Brave; no Arch, o pacote da comunidade (AUR).
_instalar_brave() {
    local chave
    case "$FAMILIA" in
        debian)
            instalar_pacotes curl
            chave=/usr/share/keyrings/brave-browser-archive-keyring.gpg
            if simulando; then
                echo "[simulação] baixar a chave do Brave para $chave"
            else
                baixar "$_BRAVE_APT/brave-browser-archive-keyring.gpg" "$chave" || return 1
            fi
            gravar_arquivo /etc/apt/sources.list.d/brave-browser.sources <<FIM
Types: deb
URIs: $_BRAVE_APT
Suites: stable
Components: main
Architectures: amd64 arm64
Signed-By: $chave
FIM
            familia_atualizar || return 1 ;;
        fedora)
            _repositorio_rpm /etc/yum.repos.d/brave-browser.repo ;;
        opensuse)
            _repositorio_rpm /etc/zypp/repos.d/brave-browser.repo
            # Aceita só a chave deste repositório, em vez de todas.
            executar rpm --import "$_BRAVE_RPM/brave-core.asc" || return 1
            _zypper refresh brave-browser || return 1 ;;
    esac
    instalar_pacotes --opcional brave
}

instalar_modulo() {
    if ! tem_janelas; then pular "este sistema não tem interface gráfica"; fi
    if tem_brave; then
        log "Brave já instalado"
    else
        case "$(uname -m)" in
            x86_64|aarch64) ;;
            *) pular "o Brave não existe para este processador" ;;
        esac
        _instalar_brave || falhar "Não consegui preparar o repositório do Brave."
        simulando || tem_brave || pular "o Brave não está disponível por aqui; veja brave.com/linux"
    fi
    extensoes_brave
    feito "Brave pronto. Ele pode mostrar 'gerenciado pela sua organização': é a política que instala o Bitwarden."
}
