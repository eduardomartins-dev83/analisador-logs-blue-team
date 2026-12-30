# Analisador de Logs de Acesso — Projeto Blue Team

Projeto em Python criado por **Eduardo** durante sua transição de carreira da área administrativa e financeira para a Segurança Cibernética, com foco em Blue Team (defesa).

O programa lê registros de acesso a um sistema, identifica padrões suspeitos e gera um relatório de segurança consolidado, exibido na tela e salvo em arquivo de texto.

## O que o projeto detecta

- Falhas de login agrupadas por usuário e por endereço IP
- Possível ataque de força bruta: IPs com muitas falhas de login
- Login com sucesso após várias falhas seguidas, sinal de possível invasão
- Acessos fora do horário comercial
- Relatório final consolidado para leitura e tomada de decisão

## Como executar

Pré-requisito: Python 3 instalado.

```bash
python analisador_logs.py
```

O programa lê o arquivo `logs_acesso_exemplo.txt`, mostra o relatório no terminal e salva o mesmo conteúdo em `relatorio.txt`.

## Exemplo de resultado

Com o log de exemplo incluído no projeto, o relatório identifica:

- 15 registros analisados e 9 falhas de login
- Alerta de possível força bruta para dois IPs
- Um sucesso suspeito: usuário `admin` entrando após várias falhas
- Acessos fora do horário comercial durante a noite

Os dados do log de exemplo são simulados, criados apenas para estudo e teste das detecções.

## Estrutura do projeto

- `analisador_logs.py` — código principal do analisador
- `logs_acesso_exemplo.txt` — log simulado usado nos testes
- `relatorio.txt` — relatório gerado a cada execução

## O que estou aprendendo com este projeto

- Leitura e interpretação de logs de acesso
- Lógica de detecção usada por equipes de defesa (Blue Team / SOC)
- Python aplicado à automação: leitura e escrita de arquivos, listas, dicionários, funções e contagem com `Counter`
- Consolidação de informações em relatório para apoiar decisões

## Próximos passos

- [ ] Usar a biblioteca `datetime` para medir a velocidade das tentativas de login
- [ ] Analisar um log real de servidor Linux (`auth.log`)
- [ ] Gerar o relatório também em CSV
- [ ] Criar gráficos simples dos acessos e alertas
