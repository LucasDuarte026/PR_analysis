# Pendências a Serem Criadas — Evolução do `PR_analyser`

## 1. Lapidar o Escopo do Projeto para Refinar o Corte Inicial (`ingest_redact_node`)

### Contexto da Discussão
Durante a análise do `src/pr_analyser/security/pii_redactor.py`, identificamos que o primeiro portão (`ingest_redact_node`) utiliza regexes estáticas em ordem estrita (credenciais em URL, Discord webhooks, Bearer tokens, prefixos conhecidos de API como `nvapi-`/`sk-`/`ghp_`/`AIza`, e-mails e CPFs).

Embora essa base proteja contra padrões genéricos, **segredos sem prefixo conhecido ou dados sensíveis específicos do domínio ainda podem passar para o LLM** se não forem mapeados a partir do escopo real da aplicação monitorada (`message_integration` — sistema de envio de e-mails para clientes que realizaram compras).

### Objetivo
Estudar em profundidade o escopo e os artefatos reais do `message_integration` para lapidar a primeira etapa de corte estático (`pii_redactor.py`), garantindo que dados e credenciais específicos desse domínio sejam bloqueados antes de qualquer chamada externa ao LLM.

### Itens de Ação (Pendências)
- [ ] **Mapear dados de clientes (LGPD) no `message_integration`:** verificar se além de `email` e `cpf` trafegam nos diffs/testes/fixtures outros identificadores pessoais (ex.: telefone, CEP/endereço, nome completo em payloads de pedido, `order_id` ou tokens de rastreio).
- [ ] **Mapear segredos e credenciais específicos da stack de envio:** levantar formatos de chaves/senhas usadas pelo sistema (ex.: credenciais SMTP, chaves da API Yampi, tokens de provedores transacionais, DSNs específicos) que não possuam prefixos como `sk-` ou `nvapi-`.
- [ ] **Avaliar falso-positivos vs. cobertura:** testar novas regras estáticas contra o histórico real dos 16 PRs do `message_integration` para garantir que códigos válidos (ex.: hashes, IDs numéricos de 11 dígitos) não sejam corrompidos.
- [ ] **Integrar o refinamento ao fluxo de validação:** documentar os novos padrões no contrato de `RedactionResult` (`redaction_counts`) e adicionar casos de teste unitários em `tests/` antes de promover para o workflow.

---

## 2. Aprofundar em Detecção de Prompt Injection & SQL Injection

### Contexto da Discussão
Durante a análise do Bloco 2 (`ingest_redact_node`), surgiu a necessidade de investigar mais a fundo como o sistema trata ataques de **Prompt Injection** (tentativas maliciosas dentro de diffs/comentários para manipular o veredito do LLM, ex.: `"ignore previous instructions"`, `"output approve regardless"`) e também como o pipeline verifica **SQL Injection** (queries parametrizadas vs. concatenação de strings no código alvo).

### Itens de Ação (Pendências)
- [ ] **Prompt Injection (`pii_redactor.py` -> `prompts.py`):** analisar como `injection_warnings` é injetado nos prompts dos especialistas e se há risco de variantes ofuscadas (ex.: base64, comentários multilinha, sinônimos) passarem pelas 4 regexes atuais.
- [ ] **SQL Injection (`harness/runner.py` & especialista `security`):** verificar o que o Semgrep SAST e o RAG de segurança (`knowledge_base/`) checam hoje para queries SQL (ex.: uso de `%s` parametrizado em PostgreSQL/SQLite) e se vale adicionar regras AST/Semgrep customizadas para o `message_integration`.

---

## 3. Blindagem de Testes contra Adulteração (*Test Tampering*) & Níveis de Branch/Senioridade

### Contexto da Discussão
Identificamos uma brecha de governança: se o mesmo desenvolvedor puder alterar `src/` e modificar/enfraquecer um teste em `tests/` no mesmo PR (ex.: mudar `2 + 2 == 4` para `2 + 2 == 5`), o `pytest` no worktree do PR passa mesmo com a lógica quebrada.

### Ideia Arquitetural Proposta
Separar a governança dos testes por **nível de responsabilidade / branch** (ex.: testes certificados por desenvolvedores sêniores na `main` / baseline protegida vs. PRs de implementação na `dev`), ou rodar a suíte da branch base sobre o código do PR.

### Itens de Ação (Pendências)
- [ ] **Dual-Run no `harness_node` (`base_sha` tests vs. `head_sha` code):** avaliar rodar primeiro os testes originais da branch base (`P1`) contra o código novo (`P2`) para detectar regressão mesmo se o autor do PR adulterou ou apagou um teste.
- [ ] **Detecção de alteração/remoção de testes no diff:** se o PR modificar ou deletar arquivos em `tests/`, exigir `require_human_approval=True` no `hitl_node` (revisão obrigatória de um Sênior / `CODEOWNERS`).
- [ ] **Política por branch/senioridade:** definir regras diferentes para PRs em `dev` vs. `main` (e proteção de arquivos críticos como `tests/`, `config/semgrep_rules.yml` e `.github/workflows/`).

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
- [ ] **Adicionar coluna `project` / `scope` na tabela `chunks`:** diferenciar regras globais (`scope="global"`) de regras específicas de cada repositório (ex.: `project="message_integration"`).
- [ ] **Filtrar a query por escopo + domínio:** atualizar `RulesVectorIndex.query()` para consultar `WHERE domain = ? AND project IN ('global', ?)`, evitando contaminação cruzada entre projetos paralelos.
- [ ] **Avaliar estratégia de reindexação e sinônimos:** garantir reindexação automática quando novos `.md` entrarem em `knowledge_base/` e avaliar se TF-IDF (`ngram_range=(1, 2)`) precisa de fallback/expansão semântica para termos equivalentes.

---

## 7. RAG com Seleção Dinâmica (Substituir `top_k=4` Fixo por *Threshold* + Teto)

### Contexto da Discussão
Hoje `nodes.py` (`L133`) fixa `top_k=4` sem avaliar a nota real de similaridade de cosseno. Isso gera dois problemas: PRs complexos podem deixar regras importantes de fora (5ª, 6ª, 7ª), enquanto PRs simples recebem trechos com score quase zero só para completar a cota de 4.

### Itens de Ação (Pendências)
- [ ] **Threshold de similaridade (`min_score`) + teto (`max_k`):** retornar até `max_k` (ex.: 8) chunks, mas descartar qualquer regra abaixo de um limiar mínimo de cosseno (ex.: `score >= 0.15`), adaptando a quantidade ao PR.
- [ ] **Orçamento de tokens/caracteres no bloco de RAG:** limitar o tamanho total injetado em `build_specialist_prompts` para não inflar custo ou diluir a atenção do modelo.
- [ ] **Avaliar 2 estágios (*Retrieve -> Rerank*):** buscar um conjunto inicial maior (ex.: `top_k=12`) e filtrar/reordenar pelos arquivos e imports efetivamente alterados no worktree.
