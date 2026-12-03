# Roteiro de gravação — 10 a 15 minutos

Use fonte grande no terminal e mostre comandos executados de verdade. Não simule resultados.

| Tempo sugerido | Demonstração |
|---|---|
| 0:00–1:00 | Nome, matrícula, arquitetura e compose |
| 1:00–2:00 | Subida limpa e `docker compose ps` |
| 2:00–3:30 | AC raiz/intermediária, certificados e extensões |
| 3:30–5:00 | TLS 1.3 e mTLS: sem certificado recusado, certificado válido aceito |
| 5:00–6:00 | Registro e arquivo de chaves cifrado |
| 6:00–8:00 | Alice → Bruno e Bruno → Alice; envelope sem texto claro |
| 8:00–11:30 | Ataques e revogação de Eva |
| 11:30–12:30 | Testes automatizados |
| 12:30–14:00 | Explicação de X25519/HKDF/AES-GCM/Ed25519 no código |

Checklist de fala:
- TLS/mTLS protege transporte e autentica o cliente.
- E2EE protege o conteúdo contra leitura pelo servidor.
- O cabeçalho é AAD e a assinatura cobre cabeçalho, nonce e cifrado.
- Metadados continuam visíveis.
- Informe honestamente quais testes passaram e quais não foram implementados.
