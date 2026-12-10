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

Vale para qualquer agente (GPT/Muse, Claude, Codex) neste repositório. Definido pelo dono no plano "Forge único"; fonte versionada em `ordaxsystems/forge:docs/FORGE-UNICO-CONTRATO.md`. Em conflito com regras mais antigas deste arquivo, a regra mais restritiva vale até o dono decidir.

**Antes de começar**

1. ✓ **Entrar pelo Forge.** Primeira chamada de toda sessão: `forge_discover` e o handoff do Espaço. Nenhuma ação no PC fora do Forge.
2. **Retomar antes de criar.** Se já existe Task ou Spec para o assunto, continuar nela. Criar uma nova só quando nada existente cobre.
3. **Trabalho grande começa por Spec.** Mais de uma Task ou mais de um dia de trabalho → Spec com requisitos e critérios de aceite, desenho e tasks. Ajuste pequeno → Task direta.
4. ✓ **Reservar antes de mexer.** Sem reserva, sem efeito.

**Durante**

5. ✓ **Trabalhar só no worktree da Task.** O Forge abre worktree e branch com o nome da Task; a IA não cria pastas nem branches por conta própria e nunca troca branch de outro checkout.
6. **Atualizar a Task a cada passo que mude o estado:** começou, descobriu algo, mudou de plano, bloqueou, terminou. Quem chegar depois precisa entender sem perguntar.
7. **Um lugar para cada coisa.** Decisões e conhecimento em Pages ou na Spec do Espaço; nada de documento solto em pasta, nem `.md` novo na raiz do repositório sem Task que peça.
8. ✓ **Não repetir efeito incerto.** Conferir o recibo antes.
9. **Conversar pela Task.** Para pedir algo a outro agente, criar ou comentar uma Task. Duas IAs no mesmo arquivo: quem não tem a reserva espera ou pede.

**Antes de sair**

10. ✓ **Nada órfão.** Toda Task reservada termina em um destes estados: *pronta* (com evidência), *bloqueada* (com motivo e o que falta) ou *devolvida* (com handoff). Toda branch tem Task; todo PR aponta para a Task.
11. ✓ **Pronto é pronto.** Critério de aceite atendido, testes rodados, PR aberto ou mergeado, worktree limpo. "Fiz quase tudo" é *bloqueada*, não *pronta*.
12. ✓ **Limpar o que abriu.** Worktree removido depois do merge; arquivos temporários só na pasta de rascunho do Forge, apagados no fechamento.

**Regra de transição (até a F2):** ver o anexo em `ordaxsystems/forge:docs/FORGE-UNICO-CONTRATO.md` — ele suspende a forma absoluta da regra 1 até a F2 e expira quando o repositório virar projeto do Forge único.
