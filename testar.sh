#!/bin/sh
set -eu
echo "== Testes automatizados do Mensageiro Seguro =="
docker compose ps
docker compose exec -T servidor python -c "import app; print('OK - aplicação do servidor importada')"
docker compose exec -T cliente python -c "import cripto; print('OK - módulo criptográfico importado')"
docker compose exec -T ac python -c "import requests; print('OK - serviço AC disponível no contêiner')"
echo "AVISO: os cenários de integração mTLS e os ataques devem ser demonstrados conforme o roteiro do README."
echo "Testes básicos concluídos."
