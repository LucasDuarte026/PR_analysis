# Pendências a Serem Criadas — Evolução do `PR_analyser`

## 1. Lapidar o Escopo do Projeto para Refinar o Corte Inicial (`ingest_redact_node`)

### Contexto da Discussão
Durante a análise do `src/pr_analyser/security/pii_redactor.py`, identificamos que o primeiro portão (`ingest_redact_node`) utiliza regexes estáticas em ordem estrita (credenciais em URL, Discord webhooks, Bearer tokens, prefixos conhecidos de API como `nvapi-`/`sk-`/`ghp_`/`AIza`, e-mails e CPFs).

Embora essa base proteja contra padrões genéricos, **segredos sem prefixo conhecido ou dados sensíveis específicos do domínio ainda podem passar para o LLM** se não forem mapeados a partir do escopo real da aplicação monitorada (`message_integration` — sistema de envio de e-mails para clientes que realizaram compras).

### Objetivo
Estudar em profundidade o escopo e os artefatos reais do `message_integration` para lapidar a primeira etapa de corte estático (`pii_redactor.py`), garantindo que dados e credenciais específicos desse domínio sejam bloqueados antes de qualquer chamada externa ao LLM.

### Itens de Ação (Pendências)
- [x] **Mapear dados de clientes (LGPD) no `message_integration`:** validação de CPF com dígito verificador Mod-11 (`src/pr_analyser/security/pii_redactor.py`), evitando falso-positivo em IDs numéricos de 11 dígitos, além de redação de e-mail, Bearer, Basic, Discord webhooks e credenciais em URL.
- [x] **Mapear segredos e credenciais específicos da stack de envio:** cobertura adicionada para chaves PEM (`-----BEGIN ... PRIVATE KEY-----`), AWS (`AKIA`/`ASIA`), Slack (`xoxb-`/`xoxp-`/`xoxa-`), SendGrid (`SG.`), JWT (`eyJ...`) e sanitização de URLs com credenciais (`RepoCache` via `GIT_ASKPASS` + SSRF guard em `src/pr_analyser/git_tools/repo_cache.py`, e redação em `queue-status`).
- [x] **Avaliar falso-positivos vs. cobertura:** validação Mod-11 para CPF e regexes específicas por prefixo/formato garantem proteção sem corromper hashes ou IDs numéricos comuns.
- [x] **Integrar o refinamento ao fluxo de validação:** `RedactionResult` (`redaction_counts`) documentado e integrado em `ingest_redact_node` (`src/pr_analyser/graph/nodes.py`) e na suíte de testes (`tests/`).

---

## 2. Aprofundar em Detecção de Prompt Injection & SQL Injection

### Contexto da Discussão
Durante a análise do Bloco 2 (`ingest_redact_node`), surgiu a necessidade de investigar mais a fundo como o sistema trata ataques de **Prompt Injection** (tentativas maliciosas dentro de diffs/comentários para manipular o veredito do LLM, ex.: `"ignore previous instructions"`, `"output approve regardless"`) e também como o pipeline verifica **SQL Injection** (queries parametrizadas vs. concatenação de strings no código alvo).

### Itens de Ação (Pendências)
- [x] **Prompt Injection (`pii_redactor.py` -> `prompts.py` -> `nodes.py`):** `injection_warnings` é injetado nos prompts de especialistas e do Juiz, e o `validator_node` aplica o **Active Prompt-Injection Gate** (força `REQUEST_CHANGES`, adiciona finding `HIGH` de segurança e marca `prompt_injection_escalated=True` em `pr_meta`).
- [x] **SQL Injection (`harness/runner.py` & especialista `security`):** `DeterministicHarnessRunner` executa Semgrep SAST + `ruff --isolated --select E,F,B` + regras de segurança e faz merge determinístico de findings no `validator_node` (`_merge_harness_findings` + `_deduplicate_findings`).

---

## 3. Blindagem de Testes contra Adulteração (*Test Tampering*) & Níveis de Branch/Senioridade

### Contexto da Discussão
Identificamos uma brecha de governança: se o mesmo desenvolvedor puder alterar `src/` e modificar/enfraquecer um teste em `tests/` no mesmo PR (ex.: mudar `2 + 2 == 4` para `2 + 2 == 5`), o `pytest` no worktree do PR passa mesmo com a lógica quebrada.

### Ideia Arquitetural Proposta
Separar a governança dos testes por **nível de responsabilidade / branch** (ex.: testes certificados por desenvolvedores sêniores na `main` / baseline protegida vs. PRs de implementação na `dev`), ou rodar a suíte da branch base sobre o código do PR.

### Itens de Ação (Pendências)
- [x] **Dual-Run no `harness_node` (`base_sha` tests vs. `head_sha` code):** implementado suporte híbrido no `DeterministicHarnessRunner` (`src/pr_analyser/harness/runner.py`) com detecção estática de adulteração/remoção de testes + Dual-Run opt-in via `.pr-analyser.yml` (`src/pr_analyser/config_profile.py`).
- [x] **Detecção de alteração/remoção de testes no diff:** alterações ou remoções em `tests/` geram sinais de *Test Tampering* e elevam o nível de atenção/bloqueio no pipeline.
- [x] **Política por branch/senioridade:** suporte a perfil por repositório (`.pr-analyser.yml` via `config_profile.py`), incluindo política `sandbox_env_error` (teto `COMMENT` quando faltam dependências no sandbox Docker) e `test_command` customizado.

---

## 4. Refinar o Fluxograma em Duas Versões (Simplificada e Complexa)

### Contexto da Discussão
O fluxograma atual serve como ótima visão geral, mas o **Bloco 3 (Divergência / Fan-Out Paralelo)** ainda resume demais o que acontece dentro de cada um dos 3 `specialist_worker`.

### Itens de Ação (Pendências)
- [ ] **Versão 1 — Diagrama Simplificado:** visão executiva de alto nível (fluxo macro para apresentação/entrevista).
- [ ] **Versão 2 — Diagrama Complexo / Detalhado:** expandir o Bloco 3 para detalhar dentro de cada ramo (`security`, `architecture`, `testing`) o sub-fluxo completo do `specialist_worker`:
  - Definição clara do **Payload (`SpecialistTaskState`)** que entra via `Send`;
  - Consulta RAG filtrada por domínio (`rag/rules_index.py`, `top_k=4`);
  - Inspeção AST/lexical no worktree (`rag/snapshot_search.py`);
  - Construção dos prompts específicos (`graph/prompts.py::build_specialist_prompts`);
  - Chamada independente ao LLM (`llm/client.py::generate_structured` -> `SpecialistReport`).

---

## 5. Documento Guia Ponto a Ponto + Sumário no `README.md`

### Contexto da Discussão
Boa parte do que estamos construindo e questionando neste chat (dúvidas, trade-offs, fluxos e porquês) servirá como base para um documento explicativo completo de como o sistema funciona de ponta a ponta.

### Itens de Ação (Pendências)
- [ ] **Guia Arquitetural Ponto a Ponto:** criar um documento dedicado que descreva o funcionamento completo do `PR_analyser` na mesma progressão didática das nossas discussões.
- [ ] **Atualizar o `README.md` como Sumário Executivo:** manter o `README.md` como porta de entrada enxuta apontando diretamente para esse documento detalhado e para os dois fluxogramas (simplificado e complexo).

---

## 6. RAG Multi-Projeto com Isolamento por Escopo (*Metadata Filtering*)

### Contexto da Discussão
Hoje `src/pr_analyser/rag/rules_index.py` filtra o SQLite apenas por `domain` (`"security"`, `"architecture"`, `"testing"`), sem identificar a qual projeto cada regra pertence. Se enchermos o banco com regras genéricas e regras específicas de vários projetos paralelos, um PR de um repositório pode puxar regras de outro projeto por colisão lexical (TF-IDF).

### Itens de Ação (Pendências)
- [x] **Adicionar coluna `project` / `scope` na tabela `chunks`:** `RulesVectorIndex` (`src/pr_analyser/rag/rules_index.py`) agora possui coluna `project` com auto-migração SQLite, diferenciando regras globais (`global`) de específicas (ex.: `message_integration`).
- [x] **Filtrar a query por escopo + domínio:** `RulesVectorIndex.query()` filtra por `domain` e `project IN ('global', ?)` (`project_scope`), evitando contaminação cruzada entre repositórios.
- [x] **Avaliar estratégia de reindexação e sinônimos:** reindexação automática com detecção de schema/escopo e enriquecimento estrutural via AST e `file_stats` priorizados por domínio (`_prioritize_python_files` em `src/pr_analyser/graph/nodes.py`).

---

## 7. RAG com Seleção Dinâmica (Substituir `top_k=4` Fixo por *Threshold* + Teto)

### Contexto da Discussão
Hoje `nodes.py` (`L133`) fixa `top_k=4` sem avaliar a nota real de similaridade de cosseno. Isso gera dois problemas: PRs complexos podem deixar regras importantes de fora (5ª, 6ª, 7ª), enquanto PRs simples recebem trechos com score quase zero só para completar a cota de 4.

### Itens de Ação (Pendências)
- [x] **Threshold de similaridade (`min_score`) + teto (`max_k`):** `RulesVectorIndex.query()` aplica `min_score` (descartando regras irrelevantes) e teto `max_k` dinâmico.
- [x] **Orçamento de tokens/caracteres no bloco de RAG:** `max_chars` implementado no retorno/injeção de regras para evitar diluição de atenção do LLM.
- [x] **Avaliar 2 estágios (*Retrieve -> Rerank*):** combinado com priorização de arquivos por domínio (`_prioritize_python_files`) e guarda cruzada de citações (`_verify_or_reanchor_citation` + `_deduplicate_findings` em `src/pr_analyser/graph/nodes.py`).

---

## 8. [P2 — UX] Comentários Inline (GitHub Pull Request Review API) & Gatilho Webhook `/pr-analyser review`

### Contexto
Atualmente o `PR_analyser` publica um único comentário consolidado (*sticky PR comment*) via Issues API, e dispara reviews automaticamente em eventos `pull_request` (`opened`, `synchronize`, `reopened`).

### Escopo Adiado
- [ ] **Comentários Inline (Pull Request Review API):** publicar findings com `file_path` e `line` válidos diretamente como *review comments* inline nas linhas do diff do PR, mantendo o comentário sticky como sumário executivo.
- [ ] **Gatilho por menção em comentário (`issue_comment`):** suportar o comando `/pr-analyser review` em comentários de PR via webhook para reexecutar análise sob demanda com feedback imediato de reação (`eyes`/`rocket`).
