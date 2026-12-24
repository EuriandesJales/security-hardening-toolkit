# shellcheck shell=bash
# Instala o programa secops e os serviços dele. Vários módulos dependem disto.

_PASTA_SECOPS=/opt/secops

# Escapa barra invertida e aspas para caber num texto JSON.
_usuario_json() { local t="${1//\\/\\\\}"; printf '%s' "${t//\"/\\\"}"; }

# Copia o programa, os comandos e a configuração. Define SECOPS_MUDOU.
instalar_codigo_secops() {
    local origem="$_RAIZ_PROJETO/secops" arquivo nome raiz="${SHT_RAIZ:-}"
    SECOPS_MUDOU=0
    command -v python3 &>/dev/null || instalar_pacotes python
    if simulando; then
        echo "[simulação] instalar o programa secops em $_PASTA_SECOPS, com os comandos secops e secops-admin"
        return 0
    fi
    for arquivo in "$origem"/*.py; do
        nome=$(basename "$arquivo")
        gravar_arquivo "$_PASTA_SECOPS/secops/$nome" <"$arquivo"
        SECOPS_MUDOU=$((SECOPS_MUDOU | ARQUIVO_MUDOU))
    done
    gravar_arquivo /usr/local/bin/secops 0755 <"$_RAIZ_PROJETO/arquivos/bin/secops"
    gravar_arquivo /usr/local/sbin/secops-admin 0755 <"$_RAIZ_PROJETO/arquivos/bin/secops-admin"
    gravar_arquivo /etc/secops/secops.json <<FIM
{"usuario": "$(_usuario_json "$USUARIO_ALVO")", "uid": $USUARIO_UID, "gid": $(id -g "$USUARIO_ALVO"), "home": "$(_usuario_json "$USUARIO_HOME")", "familia": "$FAMILIA"}
FIM
    SECOPS_MUDOU=$((SECOPS_MUDOU | ARQUIVO_MUDOU))
    gravar_arquivo /etc/tmpfiles.d/secops.conf <<<'d /run/secops 0755 root root -'
    # Só o root escreve; cada arquivo tem a própria permissão de leitura.
    install -d -m 755 "$raiz/var/lib/secops" "$raiz/var/lib/secops/scans" "$raiz/run/secops"
    if [[ -d "$raiz/var/lib/secops/copias" ]]; then chmod 700 "$raiz/var/lib/secops/copias"; fi
    install -d -m 700 "$raiz/etc/secops/vpn"
}

# servico COMANDO...: systemctl, que não funciona dentro de contêiner.
servico() {
    if em_conteiner; then return 0; fi
    executar systemctl "$@"
}

# gravar_unidade NOME: copia de arquivos/systemd trocando @USUARIO@. Define ARQUIVO_MUDOU.
gravar_unidade() {
    gravar_arquivo "/etc/systemd/system/$1" \
        < <(sed "s|@USUARIO@|$USUARIO_ALVO|g" "$_RAIZ_PROJETO/arquivos/systemd/$1")
}

# instalar_scan NOME DESCRIÇÃO QUANDO [usuario]: cria o serviço e o horário de uma verificação.
instalar_scan() {
    local nome="$1" descricao="$2" quando="$3" usuario=''
    if [[ "${4:-}" == usuario ]]; then usuario="User=$USUARIO_ALVO"; fi
    gravar_arquivo "/etc/systemd/system/secops-scan-$nome.service" <<FIM
# Gerado pelo security-hardening-toolkit
[Unit]
Description=secops: $descricao

[Service]
Type=oneshot
$usuario
ExecStart=/usr/bin/python3 -I $_PASTA_SECOPS/secops/iniciar.py scan $nome
Nice=19
CPUWeight=20
IOSchedulingClass=idle
NoNewPrivileges=yes
FIM
    gravar_arquivo "/etc/systemd/system/secops-scan-$nome.timer" <<FIM
# Gerado pelo security-hardening-toolkit. Para mudar o horário: secops, aba Scans.
[Unit]
Description=secops: horário de $descricao

[Timer]
OnCalendar=$quando
Persistent=true
RandomizedDelaySec=10m

[Install]
WantedBy=timers.target
FIM
    servico daemon-reload
    servico enable --now "secops-scan-$nome.timer"
}
