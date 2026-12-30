"""Analisador de Logs de Acesso - Projeto Blue Team
Autor: Eduardo (transicao de carreira para Seguranca Cibernetica)

O que este programa faz:
1. Le um arquivo de logs de acesso
2. Conta sucessos e falhas de login por usuario e por IP
3. Alerta possivel ataque de forca bruta (muitas falhas seguidas)
4. Alerta acessos fora do horario comercial
5. Gera um relatorio simples de seguranca
"""

from collections import Counter
from datetime import datetime


ARQUIVO_LOG = "logs_acesso_exemplo.txt"
LIMITE_FALHAS = 3          # falhas seguidas que geram alerta
JANELA_SEGUNDOS = 60       # janela de tempo do ataque rapido
HORA_INICIO = 7            # inicio do horario comercial
HORA_FIM = 19              # fim do horario comercial


def ler_logs(caminho):
    registros = []
    with open(caminho, encoding="utf-8") as arquivo:
        for linha in arquivo:
            linha = linha.strip()
            if not linha:
                continue
            partes = linha.split()
            data, hora = partes[0], partes[1]
            campos = dict(p.split("=", 1) for p in partes[2:])
            registros.append({
                "data": data,
                "hora": hora,
                "usuario": campos.get("usuario", "?"),
                "ip": campos.get("ip", "?"),
                "status": campos.get("status", "?"),
            })
    return registros


def analisar(registros):
    falhas_por_ip = Counter()
    falhas_por_usuario = Counter()
    acessos_fora_horario = []
    sucessos_suspeitos = []
    falhas_seguidas = Counter()
    horarios_falhas_por_ip = {}

    for r in registros:
        hora = int(r["hora"].split(":")[0])
        if r["status"] == "FALHA":
            falhas_por_ip[r["ip"]] += 1
            falhas_por_usuario[r["usuario"]] += 1
            falhas_seguidas[r["usuario"]] += 1
            momento = datetime.strptime(r["data"] + " " + r["hora"], "%Y-%m-%d %H:%M:%S")
            horarios_falhas_por_ip.setdefault(r["ip"], []).append(momento)
        if r["status"] == "SUCESSO":
            if falhas_seguidas[r["usuario"]] >= LIMITE_FALHAS:
                sucessos_suspeitos.append(r)
            falhas_seguidas[r["usuario"]] = 0
        if hora < HORA_INICIO or hora >= HORA_FIM:
            acessos_fora_horario.append(r)

    linhas = []
    linhas.append("=" * 55)
    linhas.append("RELATORIO DE SEGURANCA - ANALISE DE LOGS DE ACESSO")
    linhas.append("=" * 55)
    linhas.append(f"Total de registros analisados: {len(registros)}")
    linhas.append(f"Falhas de login: {sum(falhas_por_ip.values())}")
    linhas.append("")

    linhas.append("ALERTAS DE POSSIVEL FORCA BRUTA (IPs com muitas falhas):")
    alertou = False
    for ip, qtd in falhas_por_ip.most_common():
        if qtd >= LIMITE_FALHAS:
            horarios = horarios_falhas_por_ip[ip]
            duracao = (horarios[-1] - horarios[0]).total_seconds()
            linhas.append(f"  [ALERTA] IP {ip}: {qtd} falhas de login em {duracao:.0f} segundos")
            if duracao <= JANELA_SEGUNDOS:
                linhas.append("           -> FORCA BRUTA RAPIDA: muitas tentativas em pouco tempo")
            alertou = True
    if not alertou:
        linhas.append("  Nenhum alerta.")
    linhas.append("")

    linhas.append("USUARIOS COM MAIS FALHAS:")
    for usuario, qtd in falhas_por_usuario.most_common():
        linhas.append(f"  {usuario}: {qtd} falha(s)")
    linhas.append("")

    linhas.append("SUCESSOS APOS MUITAS FALHAS (POSSIVEL INVASAO):")
    if sucessos_suspeitos:
        for r in sucessos_suspeitos:
            linhas.append(f"  [ALERTA] {r['data']} {r['hora']} usuario={r['usuario']} "
                          f"ip={r['ip']} status={r['status']}")
    else:
        linhas.append("  Nenhum sucesso suspeito.")
    linhas.append("")

    linhas.append("ACESSOS FORA DO HORARIO COMERCIAL:")
    if acessos_fora_horario:
        for r in acessos_fora_horario:
            linhas.append(f"  {r['data']} {r['hora']} usuario={r['usuario']} "
                          f"ip={r['ip']} status={r['status']}")
    else:
        linhas.append("  Nenhum acesso fora do horario.")

    relatorio = "\n".join(linhas)
    print  (relatorio)
    with open("relatorio.txt", "w", encoding="utf-8") as arquivo:
        arquivo.write(relatorio)
    print()
    print("Relatorio salvo em relatorio.txt")


if __name__ == "__main__":
    registros = ler_logs(ARQUIVO_LOG)
    analisar(registros)
