# Mensageiro Seguro com Docker

Projeto acadêmico de um protótipo de mensageiro seguro, desenvolvido com Docker Compose, Python, Flask e Nginx. O objetivo é estudar infraestrutura de chaves públicas (PKI), TLS 1.3 com autenticação mútua (mTLS) e criptografia de ponta a ponta.

> **Status: desenvolvimento parcial (WIP).** Este repositório registra a implementação em andamento. A inicialização dos serviços Docker e a emissão do certificado da Alice foram realizadas no ambiente de desenvolvimento, mas a autenticação mTLS do cliente ainda apresenta erro `400 The SSL certificate error`. Os fluxos completos de mensagens, ataques, revogação e testes de integração ainda precisam ser validados. Não considerar esta versão como entrega final concluída.

## 1. Arquitetura

O ambiente é composto por quatro serviços:

- **AC (`ac`)**: autoridade certificadora responsável pela infraestrutura de certificados e emissão dos certificados de usuário.
- **Proxy (`proxy`)**: Nginx que recebe conexões HTTPS na porta `8443` e exige certificado de cliente (mTLS).
- **Servidor (`servidor`)**: API Flask que armazena pacotes públicos e envelopes de mensagens.
- **Cliente (`cliente`)**: aplicação de linha de comando Python para registrar usuários, publicar chaves, enviar/receber mensagens, executar cenários de ataque e revogar certificados.

Os serviços se comunicam por uma rede Docker interna. A porta publicada no computador hospedeiro é `8443`, pelo proxy.

## 2. Tecnologias

- Docker Desktop e Docker Compose v2
- Python e Flask
- Nginx
- OpenSSL e biblioteca Python `cryptography`
- TLS 1.3 e mTLS
- ECDSA, X25519, Ed25519, HKDF, AES-GCM e scrypt (conforme os módulos implementados)

## 3. Requisitos para execução

- Windows 10/11, Linux ou macOS
- Docker Desktop com mecanismo Docker Compose v2 (ou Docker Engine + Compose)
- Git, caso deseje clonar o repositório

## 4. Preparação do ambiente

Clone o repositório e entre na pasta do projeto:

```bash
git clone <URL_DO_REPOSITORIO>
cd mensageiro-seguro-docker
```

Crie o arquivo `.env` a partir do modelo:

**PowerShell:**

```powershell
Copy-Item .env.example .env
notepad .env
```

**Linux/macOS/Git Bash:**

```bash
cp .env.example .env
```

Edite `MATRICULA` no `.env` conforme a orientação do professor. Não publique o arquivo `.env`.

## 5. Inicialização

Na pasta que contém `docker-compose.yml`, execute:

```bash
docker compose up -d --build
docker compose ps
```

Para consultar os logs:

```bash
docker compose logs --tail 50
```

Para encerrar os serviços sem apagar os volumes:

```bash
docker compose down
```

> Não use `docker compose down -v` durante o desenvolvimento sem necessidade: a opção `-v` remove volumes, que podem conter dados de usuários e da autoridade certificadora.

## 6. Comandos disponíveis no cliente

O CLI disponibiliza os comandos abaixo (consulte `--help` para os argumentos):

```bash
docker compose exec cliente python mensageiro.py --help
docker compose exec cliente python mensageiro.py registrar alice
docker compose exec cliente python mensageiro.py registrar bruno
docker compose exec cliente python mensageiro.py registrar eva
```

Outros comandos previstos no CLI:

```bash
docker compose exec cliente python mensageiro.py enviar alice bruno "Mensagem de teste"
docker compose exec cliente python mensageiro.py receber bruno
docker compose exec cliente python mensageiro.py revogar eva
docker compose exec cliente python mensageiro.py atacar --help
```

As senhas são solicitadas interativamente. Não coloque senhas diretamente nos comandos, no código ou no repositório.

**Atenção:** devido à falha mTLS indicada no status deste documento, os comandos que dependem de autenticação por certificado podem não funcionar corretamente nesta versão. Não registrar novamente um usuário que já possua dados persistidos sem antes verificar o estado dos volumes.

## 7. Componentes do repositório

```text
mensageiro-seguro-docker/
├── ac/                 # Autoridade certificadora
├── cliente/            # CLI e funções criptográficas
├── servidor/           # API de armazenamento
├── proxy/              # Configuração Nginx/TLS/mTLS
├── docs/               # Matriz de requisitos e roteiro do vídeo
├── docker-compose.yml
├── .env.example
├── .gitignore
└── testar.sh
```

## 8. Criptografia prevista no protótipo

Os módulos criptográficos incluem mecanismos consolidados da biblioteca `cryptography`, como:

- **X25519** para acordo de segredo;
- **HKDF-SHA256** para derivação de chave;
- **AES-256-GCM** para confidencialidade e autenticação dos dados;
- **Ed25519** para assinatura e verificação de integridade/autoria;
- **scrypt** para derivar chave a partir da senha e proteger material privado em repouso.

A implementação deve ser revisada e testada integralmente antes de se afirmar conformidade com todos os requisitos do trabalho. O servidor deve armazenar apenas envelopes cifrados, e não o texto claro das mensagens.

## 9. Testes

O script disponível pode ser executado em ambiente Linux, WSL ou Git Bash:

```bash
chmod +x testar.sh
./testar.sh
```

No Windows PowerShell, também é possível executar individualmente os comandos contidos no script. **O script atual realiza verificações básicas de containers/importação; não representa, sozinho, aprovação de todos os testes exigidos pelo enunciado.**

Antes da entrega final, ainda devem ser executados e registrados testes de:

1. Inicialização limpa do ambiente;
2. Emissão e validação da cadeia de certificados;
3. Conexão sem certificado (deve ser recusada) e com certificado válido (deve ser aceita);
4. Registro de Alice e Bruno;
5. Envio, armazenamento cifrado, recebimento e resposta;
6. Alteração de envelope, assinatura inválida e repetição de mensagem;
7. Tentativa de publicação em nome de outro usuário;
8. Revogação do certificado de Eva e recusa de nova conexão;
9. Todos os cenários de ataque definidos pelo professor.

Não marcar um teste como aprovado sem executar o cenário e observar o resultado esperado.

## 10. Pendências conhecidas

- Corrigir e validar a autenticação mTLS do cliente: no ambiente de desenvolvimento, o Nginx retorna `400 The SSL certificate error` ao receber uma requisição com o certificado da Alice.
- Validar corretamente a cadeia X.509 completa e a lista de certificados revogados (LCR/CRL).
- Revisar a proteção e o ciclo de vida da chave privada da AC raiz.
- Completar os cenários do comando `atacar` conforme o enunciado.
- Ampliar `testar.sh` para testes automatizados reais, incluindo integração e casos negativos.
- Validar os fluxos de envio/recebimento, fixação de chaves e proteção contra repetição.
- Gravar o vídeo de demonstração de 10 a 15 minutos solicitado pelo professor.

## 11. Segurança e arquivos que não devem ser versionados

Nunca envie ao GitHub:

- `.env`;
- senhas;
- chaves privadas (`*-key.pem`, `*.key`, `*.p12`, `*.pfx`);
- certificados e dados pessoais de usuários, quando gerados para execução;
- bancos de dados, logs e volumes persistentes;
- diretórios `__pycache__`, ambientes virtuais ou caches.

O `.gitignore` deve permanecer ativo. Antes de cada `git add`, confira o conteúdo com `git status --short` e, se necessário, `git diff --cached --name-only`.

## 12. Entrega acadêmica

Conforme o enunciado, a entrega final deverá incluir:

1. Link do repositório Git ou arquivo ZIP contendo o código-fonte, sem chaves privadas, senhas ou volumes de dados;
2. `README.md` com instruções de execução/testes e justificativas técnicas solicitadas;
3. Vídeo narrado de 10 a 15 minutos, disponibilizado por link com permissão de visualização.

Esta versão do repositório é parcial e deve ser atualizada após a correção e validação das pendências acima.

## Referências técnicas

- RFC 8446 — TLS 1.3
- RFC 5280 — X.509 e infraestrutura de certificados
- RFC 7748 — X25519
- RFC 5869 — HKDF
- RFC 8032 — Ed25519
- RFC 7914 — scrypt
- NIST SP 800-38D — AES-GCM
- Documentação da biblioteca `cryptography`: https://cryptography.io/
- Documentação do Nginx: https://nginx.org/en/docs/
