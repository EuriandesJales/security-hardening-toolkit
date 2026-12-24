# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Antivírus ClamAV, com atualização automática da lista de vírus, e ClamTk"
MODULO_PADRAO=ligado

# O nome do serviço que atualiza a lista muda em cada família.
_servico_atualizacao() {
    local unidade
    for unidade in clamav-freshclam.service freshclam.timer freshclam.service; do
        if systemctl cat "$unidade" &>/dev/null; then echo "$unidade"; return 0; fi
    done
    return 1
}

instalar_modulo() {
    local raiz="${SHT_RAIZ:-}" conf unidade

    instalar_pacotes clamav
    instalar_pacotes --opcional clamav-atualizacao
    if tem_janelas; then instalar_pacotes --opcional clamtk; fi

    # Algumas distros entregam o arquivo com a linha "Example", que impede o programa de rodar.
    for conf in /etc/freshclam.conf /etc/clamav/freshclam.conf; do
        if grep -qsx 'Example' "$raiz$conf"; then
            copia_de_seguranca "$conf" >/dev/null
            gravar_arquivo "$conf" < <(sed 's/^Example$/#Example/' "$raiz$conf")
        fi
    done

    if em_conteiner; then return 0; fi
    if unidade=$(_servico_atualizacao); then
        executar systemctl enable --now "$unidade"
        # Um timer só rodaria no próximo horário; a primeira lista é necessária agora.
        if [[ "$unidade" == *.timer ]] && ! compgen -G "$raiz/var/lib/clamav/daily.c?d" >/dev/null; then
            executar systemctl start --no-block "${unidade%.timer}.service"
        fi
        feito "A lista de vírus é baixada em segundo plano e se atualiza sozinha."
    elif ! simulando; then
        aviso "Não achei o serviço que atualiza a lista de vírus. Atualize à mão com: sudo freshclam"
    fi
}
