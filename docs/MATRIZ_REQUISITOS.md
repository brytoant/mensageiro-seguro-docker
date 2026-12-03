# Matriz de rastreabilidade

| Etapa | Evidência no repositório | Situação desta base |
|---|---|---|
| 1 Docker | docker-compose.yml, rede, volumes, apenas proxy publicado | Implementado estruturalmente |
| 2 AC/PKI | ac/ca_service.py, emissão CSR e CRL | Parcial; chave raiz permanece no volume |
| 3 TLS/mTLS | proxy/nginx.conf | Parcial; revisar cadeia de confiança e CRL antes da avaliação |
| 4 Chaves | cliente/cripto.py e CLI registrar | Parcial; proteção scrypt/AES-GCM implementada |
| 5 Envio E2EE | X25519, HKDF, AES-GCM, AAD, Ed25519 | Implementado no fluxo criptográfico |
| 6 Recebimento | assinatura, timestamp, replay e GCM | Implementado no fluxo criptográfico; cadeia completa requer reforço |
| 7 Ataques | comando atacar | Não concluído; scaffold |
| 8 Testes | testar.sh | Básicos; integração completa pendente |
| Vídeo | docs/ROTEIRO_VIDEO.md | Deve ser gravado pelo aluno |
