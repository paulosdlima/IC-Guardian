# IC Guardian 4.4

Sistema de monitoramento, descoberta e identificação de computadores e
equipamentos de rede, com interface web e persistência em PostgreSQL.

**IC Guardian © 2026 • Desenvolvido por Paulo Lima**

## Recursos atuais

O IC Guardian atualmente permite:

1.  Descobrir computadores e equipamentos conectados às redes
    monitoradas.
2.  Monitorar status **ONLINE**, **OFFLINE** e **DETECTADO**.
3.  Medir latência e perda de pacotes dos equipamentos que respondem às
    verificações.
4.  Detectar via **ARP** equipamentos que existem na rede mesmo quando
    não respondem a ping/ICMP.
5.  Monitorar múltiplas redes e sub-redes.
6.  Descobrir automaticamente redes privadas pela tabela de rotas do
    Windows.
7.  Aprender novas redes a partir da tabela ARP/vizinhos do Windows.
8.  Identificar endereço IP, MAC, hostname e rede do equipamento.
9.  Identificar o fabricante pelo endereço MAC/OUI, quando disponível.
10. Estimar ou identificar o tipo do equipamento, incluindo computadores
    Windows, dispositivos de rede e outros equipamentos.
11. Permitir editar o nome e o tipo do equipamento diretamente pelo
    Guardian e salvar essas informações no PostgreSQL.
12. Detectar portas e serviços monitorados, como SMB, RPC, RDP,
    HTTP/HTTPS e serviços do próprio IC Guardian.
13. Manter histórico de monitoramento para gráficos de latência e
    análise do equipamento.
14. Exibir equipamentos com pior desempenho e resumo de alertas ativos.
15. Executar limpeza automática do histórico conforme o período de
    retenção configurado.
16. Mostrar um temporizador para a próxima limpeza do histórico.

## Importante

O IC Guardian consegue descobrir e monitorar diversos aspectos dos
equipamentos sem instalar agentes nos outros computadores.

Um equipamento que não responde a **ping/ICMP** não é necessariamente
considerado inexistente. Quando há evidência na tabela ARP, o Guardian
pode apresentá-lo como **DETECTADO**.

Nesse caso, a perda de pacotes é exibida como `—`, pois não existe uma
medição ICMP válida que permita afirmar que houve 100% de perda.

A descoberta por ARP é especialmente útil em computadores Windows e
outros dispositivos configurados para bloquear respostas ICMP.

### Consumo de banda

O IC Guardian **não afirma descobrir qual equipamento está consumindo
mais banda** apenas observando a LAN a partir de um computador comum.

Para obter RX/TX, Mbps e consumo real de todos os equipamentos de forma
confiável, é necessário acesso ao equipamento que concentra ou observa o
tráfego, como roteador, firewall ou switch gerenciável com recursos
apropriados.

## Recomendado: executar diretamente no Windows

A execução direta no Windows é recomendada porque o IC Guardian pode
utilizar recursos locais como:

-   tabela ARP;
-   tabela de rotas IPv4;
-   resolução de hostname;
-   descoberta de redes;
-   testes ICMP;
-   sondagem TCP de portas e serviços.

Isso normalmente fornece informações mais completas do que executar o
scanner exclusivamente dentro do Docker Desktop.

## Instalação

1.  Extraia a pasta do IC Guardian.
2.  Configure o arquivo `.env`.
3.  Execute `INICIAR_IC_GUARDIAN.bat`.
4.  Aguarde a inicialização do ambiente.
5.  Acesse no navegador:

`http://localhost:8001`

Na primeira execução, o script pode criar o ambiente virtual Python e
instalar as dependências necessárias.

## PostgreSQL

O IC Guardian utiliza PostgreSQL para persistir informações dos
equipamentos e o histórico de monitoramento.

Exemplo de configuração:

``` env
DATABASE_URL=postgresql://postgres:SUA_SENHA@localhost:5432/SEU_DB
```

Entre as informações persistidas estão identificação do equipamento, IP,
MAC, hostname, fabricante, tipo, rede, status e dados utilizados pelo
histórico do monitoramento.

## Configuração do `.env`

Exemplo baseado na configuração atual:

``` env
# Faixa fixa da rede.
# No modo multirredes, deixe vazio.
NETWORK_CIDR=

# PostgreSQL
DATABASE_URL=postgresql://postgres:SUA_SENHA@localhost:5432/SEU_DB

# Intervalo automático entre varreduras, em segundos
SCAN_INTERVAL=60

# Timeout do ping
PING_TIMEOUT_MS=500

# Quantos hosts verificar simultaneamente
CONCURRENCY=50

# Retenção do histórico
HISTORY_RETENTION_DAYS=30

# Intervalo entre verificações de limpeza
CLEANUP_INTERVAL_SECONDS=86400

# Descoberta rápida
DISCOVERY_PING_COUNT=1

# Medição detalhada de perda
PACKET_LOSS_COUNT=4

# Descoberta automática pelas rotas do Windows
AUTO_DISCOVER_NETWORKS=true
AUTO_DISCOVER_INTERVAL_SECONDS=300
AUTO_DISCOVER_MAX_ADDRESSES=1024

# Aprender redes pela tabela ARP/vizinhos
LEARNED_NETWORKS_ENABLED=true
LEARNED_NETWORK_PREFIX=24
LEARNED_NETWORK_PROBE_HOSTS=1,254

# Identificação de fabricante por MAC/OUI
OUI_LOOKUP_ENABLED=true
```

### `NETWORK_CIDR`

No modo multirredes, `NETWORK_CIDR` pode permanecer vazio.

O Guardian mantém as redes monitoradas no banco e também pode descobrir
novas redes automaticamente conforme a configuração habilitada.

### Descoberta automática de redes

Com:

``` env
AUTO_DISCOVER_NETWORKS=true
```

o Guardian verifica redes privadas encontradas nas rotas do Windows.

`AUTO_DISCOVER_MAX_ADDRESSES=1024` limita o cadastro automático a redes
com até 1024 endereços.

Além disso:

``` env
LEARNED_NETWORKS_ENABLED=true
LEARNED_NETWORK_PREFIX=24
```

permite aprender possíveis redes a partir de evidências encontradas na
tabela ARP/vizinhos.

## Status dos equipamentos

### ONLINE

Equipamento respondeu às verificações utilizadas pelo Guardian e está
acessível.

### OFFLINE

Equipamento conhecido que deixou de ser alcançado conforme os critérios
de monitoramento.

### DETECTADO

Há evidência de que o equipamento está presente na rede, por exemplo via
ARP, mas ele não respondeu às verificações necessárias para
classificá-lo como ONLINE.

Isso evita considerar automaticamente como OFFLINE um computador que
simplesmente bloqueia ICMP.

## Identificação dos equipamentos

O Guardian pode trabalhar com:

-   hostname;
-   endereço IPv4;
-   endereço MAC;
-   fabricante;
-   tipo estimado ou identificado;
-   rede/sub-rede;
-   método de detecção.

Exemplo:

``` text
DESKTOP-8OQUBQJ
IP: 192.168.0.215
Fabricante: Giga-Byte Technology Co., Ltd.
Tipo: COMPUTADOR / WINDOWS
Status: DETECTADO
Método: ARP
Perda: —
```

Quando o MAC utiliza endereço privado/aleatório, o Guardian pode
informar **MAC PRIVADO / ALEATÓRIO** em vez de atribuir um fabricante
incorreto.

## Portas e serviços

O Guardian pode realizar sondagem TCP para ajudar a identificar
equipamentos que não respondem a ping e também apresentar serviços
detectados.

Exemplos:

``` text
135/TCP • RPC
139/TCP • NetBIOS
445/TCP • SMB
3389/TCP • RDP
80/TCP • HTTP
443/TCP • HTTPS
8000/TCP • HTTP-ALT
8001/TCP • IC Guardian/API
```

Uma porta aberta é uma evidência adicional de que o equipamento está
acessível, mesmo quando ICMP está bloqueado.

## Interface

O painel apresenta, entre outras informações:

-   redes monitoradas;
-   próxima limpeza;
-   equipamentos encontrados;
-   equipamentos online;
-   equipamentos offline;
-   detectados via ARP;
-   equipamentos com latência alta;
-   latência média;
-   tabela de equipamentos;
-   fabricante;
-   tipo estimado;
-   perda;
-   TTL;
-   última detecção;
-   detalhes do equipamento selecionado;
-   serviços detectados;
-   gráfico histórico de latência;
-   equipamentos com pior desempenho;
-   resumo de alertas ativos.

Os equipamentos também podem receber nomes amigáveis, por exemplo:

``` text
PC-Financeiro-01
Impressora-RH
Access Point
Servidor
```

Essas informações podem ser editadas pelo Guardian e persistidas no
PostgreSQL.

## Histórico e limpeza automática

O período de retenção pode ser definido por:

``` env
HISTORY_RETENTION_DAYS=30
```

Com 30 dias configurados, registros históricos mais antigos podem ser
removidos automaticamente pelo processo de limpeza.

A interface apresenta o tempo restante para a próxima execução da
limpeza.

## API

A aplicação disponibiliza endpoints HTTP para a interface e operações do
Guardian. Entre os endpoints básicos estão:

-   `GET /api/status`
-   `GET /api/devices`
-   `POST /api/scan`
-   `GET /docs`

A documentação interativa da API pode ser consultada em:

`http://localhost:8001/docs`

## Próximas possibilidades

A versão atual já cobre descoberta, identificação e monitoramento básico
da infraestrutura. Futuras evoluções podem incluir integração com
equipamentos de rede capazes de fornecer telemetria real.

Com acesso ao roteador, firewall ou switch gerenciável, poderão ser
avaliados recursos como:

-   RX/TX por equipamento;
-   Mbps atual;
-   histórico de tráfego;
-   pico de consumo;
-   top consumidores;
-   utilização de interfaces;
-   alertas de saturação;
-   SNMP;
-   integração com switches gerenciáveis.

## Observação

Latência alta ou perda de pacotes indicam problemas de comunicação ou
desempenho, mas isoladamente não provam que determinado equipamento
esteja consumindo toda a banda disponível.

------------------------------------------------------------------------

**IC Guardian © 2026 • Desenvolvido por Paulo Lima**
