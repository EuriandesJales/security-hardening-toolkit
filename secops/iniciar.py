"""Ponto de entrada de todas as peças. Os atalhos em /usr/local chamam este arquivo com 'python3 -I'."""
import signal
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

AJUDA = """uso: secops [comando]

  (sem comando)     abre a tela
  verificar PASTA   procura vírus numa pasta ou pendrive
  --ajuda           mostra esta ajuda
"""


def _verificar(argumentos):
    # pylint: disable=import-outside-toplevel
    from secops import quarentena, scans
    if len(argumentos) != 1 or not Path(argumentos[0]).exists():
        sys.exit("Informe uma pasta que exista. Exemplo: secops verificar ~/Downloads")
    print("Verificando… (Ctrl+C interrompe)", flush=True)
    try:
        achados, completo = scans.verificar_pasta(Path(argumentos[0]).resolve())
    except scans.Incompleto as motivo:
        sys.exit(f"Verificação incompleta: {motivo}")
    for caminho, virus in achados:
        quarentena.guardar_achado(caminho, virus)
        print(f"  {caminho}: {virus}")
    if achados:
        sys.exit(f"{len(achados)} arquivo(s) suspeito(s). Para decidir o que fazer: secops, aba Quarentena.")
    print("Nada encontrado." if completo else "Nada encontrado, mas alguns arquivos não puderam ser lidos.")


def principal():
    # pylint: disable=import-outside-toplevel
    peca, argumentos = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if peca == "tela":
        if argumentos[:1] == ["verificar"]:
            _verificar(argumentos[1:])
        elif argumentos:
            print(AJUDA)
            sys.exit(0 if argumentos[0] in ("--ajuda", "--help", "-h") else 2)
        else:
            from secops import tela
            tela.principal()
    elif peca == "coletor":
        from secops import coletor
        coletor.principal()
    elif peca == "avisos":
        from secops import avisos
        avisos.principal()
    elif peca == "scan" and len(argumentos) == 1:
        from secops import scans
        # Sem isto, parar o serviço deixaria o resultado preso em "rodando".
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        scans.executar(argumentos[0])
    elif peca == "admin":
        from secops import admin
        admin.principal(argumentos)
    else:
        sys.exit("Use o comando 'secops'.")


if __name__ == "__main__":
    principal()
