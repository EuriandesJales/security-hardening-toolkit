# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Verificações agendadas: Downloads, pasta pessoal e programas do sistema"
MODULO_PADRAO=ligado

instalar_modulo() {
    instalar_codigo_secops
    instalar_scan downloads   "vírus na pasta Downloads"        "*-*-* 12:00:00"     usuario
    instalar_scan casa        "vírus na pasta pessoal"          "Sun *-*-* 13:00:00" usuario
    instalar_scan integridade "programas do sistema alterados"  "Sat *-*-* 12:30:00"
    instalar_scan suid        "programas com poder de root"     "*-*-* 12:15:00"
    feito "Verificações agendadas. Para ver os resultados ou mudar o horário: secops"
}
