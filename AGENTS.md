# Instruções para agentes — ordax-platform

Este repositório conserva a autoridade dos seus próprios contratos, código e responsáveis. Não copiar componentes nem criar SSOT paralelo.

## Handoff de Produto MCP para próximos chats — 04/11/2026

**Não retomar missão DEV já concluída:**
[`Platform #291`](https://github.com/ordaxsystems/ordax-platform/issues/291)
foi encerrada com MCP ChatGPT → Windows físico e recibos reais;
cinco devices/credenciais antigos foram revogados e os dois
devices atuais preservados. A [PR #336](https://github.com/ordaxsystems/ordax-platform/pull/336)
integrou a operação Owner canônica; não executar outra limpeza,
migração, matrícula, grant ou teste exaustivo sem regressão atual.
O Worker público e rota Owner ainda têm **gates independentes**
e não devem ser ativados por inferência desse sucesso DEV.

A integração Aura/Fabric com a Store `CURRENT` instalada pertence
ao OS (fonte/vínculo Native) e ao Runtime (cliente Product), **não**
ao PostgreSQL/Worker. Estado vigente no OS:
[`docs/CURRENT-STATE.md` do OS](https://github.com/ordaxsystems/ordax-os/blob/main/docs/CURRENT-STATE.md).
Este repo continua dono somente de OAuth, Device/Owner,
grants/leases, autorização, dispatch e recibos remotos;
`ordax-surface` é owner da UI e `ordax-apps` dos providers.
`OS #2405` permanece release-gated e **não** é pré-requisito
para refazer MCP DEV. Sob pedido de “continue”, verificar `main`,
issue/PR atual e atuar só na lacuna daquele owner.

## Execução DEV — Evolução Rápida

Aplicar a [política transversal canônica do OrdaX](https://github.com/ordaxsystems/ordax-os/blob/main/docs/DEVELOPMENT-WORKFLOW.md#regra-operacional-transversal--evolucao-rapida-dev-2026-11-04): identificar o owner/arquivo afetado, executar diretamente a correção/implementação, integrar e só depois validar proporcionalmente ao impacto. Evitar pesquisas, testes, builds, novos workflows, documentação e PRs paralelas sem necessidade comprovada. `continue` significa avançar a entrega corrente, não reiniciar auditorias.

Gates de segurança, trust, permissões, proteção da `main`, integridade, operações destrutivas e promoção de release continuam obrigatórios quando aplicáveis. Respeitar os documentos e contratos locais; este arquivo é um encaminhamento da política de execução, não uma segunda autoridade técnica.

**Remoção de obsoletos no mesmo diff:** ao substituir um contrato ou implementação, retirar aliases sem consumidores, projeções legadas, fallbacks e testes que sustentavam o fluxo retirado. Exceção apenas para consumidores reais ainda em migração, com corte explícito. Esta diretriz aplica a política transversal acima; não cria outra autoridade nem dispensa gates de segurança.

## Contrato de trabalho das IAs (Forge único — F0)

Vale para qualquer agente (GPT/Muse, Claude, Codex) neste repositório. Definido pelo dono no plano "Forge único"; cópia de referência no PC do dono em `C:\Users\ordax\Documents\Forge-Plano\PLANO-FORGE-UNICO.md`. Em conflito com regras mais antigas deste arquivo, a regra mais restritiva vale até o dono decidir.

**Antes de começar**
1. Entrar pelo Forge quando o repositório já for um projeto do Forge (`forge_discover` + handoff). Enquanto não for (até a fase F2), seguir a regra de transição abaixo.
2. Retomar antes de criar: se já existe Task, PR ou branch para o assunto, continuar nela.
3. Trabalho grande (mais de uma Task ou mais de um dia) começa por spec: requisitos com critérios de aceite, desenho e tasks.
4. Reservar antes de mexer: sem Task registrada e assumida, sem efeito.

**Durante**
5. Trabalhar só no worktree e na branch da Task. Não criar pastas, clones ou branches avulsas; nunca trocar branch nem fazer reset em checkout de outro agente.
6. Atualizar a Task a cada mudança de estado: começou, descobriu algo, mudou de plano, bloqueou, terminou.
7. Um lugar para cada coisa: decisões em Pages/spec do Forge ou no PR; nada de documento solto nem `.md` novo na raiz sem Task que peça.
8. Não repetir efeito incerto: conferir o recibo ou o estado real antes.
9. Conversar pela Task: pedidos a outro agente viram Task ou comentário; quem não tem a reserva não mexe no mesmo arquivo.

**Antes de sair**
10. Nada órfão: toda Task termina pronta (com evidência), bloqueada (com motivo e o que falta) ou devolvida (com handoff). Toda branch tem Task; todo PR aponta para a Task.
11. Pronto é pronto: critério de aceite atendido, testes rodados, PR aberto ou mergeado, worktree limpo.
12. Limpar o que abriu: worktree removido depois do merge. Apagar qualquer coisa (arquivo, branch, worktree, PR) exige aprovação do dono.

**Regra de transição (até a F2):** repositórios que ainda não estão dentro do Forge usam o fluxo Git normal — um worktree `Documents\GitHub\_wt-<repo>-<frente>` e uma branch por frente, um PR por frente com fase, item e critério de pronto na descrição — e registram o estado em `C:\Users\ordax\Documents\Forge-Plano\ANDAMENTO.md`. Autoridade não muda: READ/WRITE/PROCESS separados, grants, claims, recibos e idempotência continuam valendo.
