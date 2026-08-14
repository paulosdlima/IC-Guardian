-- ============================================================
-- IC Guardian 4.4
-- Estrutura pública do banco PostgreSQL
-- Desenvolvido por Paulo Lima
--
-- Este arquivo contém SOMENTE estrutura:
--   - criação do banco (comando separado)
--   - tabelas
--   - constraints
--   - índices
--
-- Não contém senhas, IPs da rede, equipamentos ou histórico real.
-- ============================================================

-- ============================================================
-- ETAPA 1 - CRIAR O BANCO
-- ============================================================
-- Execute esta linha conectado ao banco "postgres".
-- Depois conecte-se ao banco "guardian_db" e execute a ETAPA 2.
--
-- CREATE DATABASE guardian_db;


-- ============================================================
-- ETAPA 2 - ESTRUTURA DO IC GUARDIAN
-- Execute os comandos abaixo dentro do banco guardian_db.
-- ============================================================

BEGIN;

-- ------------------------------------------------------------
-- 1. REDES / SUB-REDES MONITORADAS
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS rede_redes (
    id BIGSERIAL PRIMARY KEY,
    nome TEXT NOT NULL,
    cidr CIDR NOT NULL,
    ativa BOOLEAN NOT NULL DEFAULT TRUE,
    descricao TEXT,

    descoberta_automatica BOOLEAN NOT NULL DEFAULT FALSE,
    origem TEXT,
    ultima_deteccao TIMESTAMPTZ,

    status_descoberta TEXT NOT NULL DEFAULT 'MONITORANDO',
    evidencia_ip INET,

    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    atualizado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_rede_redes_cidr UNIQUE (cidr)
);

CREATE INDEX IF NOT EXISTS idx_rede_redes_ativa
    ON rede_redes (ativa);

CREATE INDEX IF NOT EXISTS idx_rede_redes_ultima_deteccao
    ON rede_redes (ultima_deteccao DESC);


-- ------------------------------------------------------------
-- 2. EQUIPAMENTOS - ESTADO ATUAL
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS rede_equipamentos (
    id BIGSERIAL PRIMARY KEY,

    ip INET NOT NULL,
    mac MACADDR,
    hostname TEXT,
    nome_exibicao TEXT,

    tipo TEXT DEFAULT 'DESCONHECIDO',
    fabricante TEXT,
    localizacao TEXT,
    descricao TEXT,

    status TEXT NOT NULL DEFAULT 'DESCONHECIDO'
        CHECK (status IN ('ONLINE', 'OFFLINE', 'DETECTADO', 'DESCONHECIDO')),

    latencia_ms NUMERIC(10,2),
    ttl INTEGER,

    primeira_deteccao TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ultima_deteccao TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ultima_mudanca_status TIMESTAMPTZ,

    ativo BOOLEAN NOT NULL DEFAULT TRUE,

    rede_id BIGINT
        REFERENCES rede_redes(id)
        ON DELETE SET NULL,

    rede_cidr CIDR,

    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    atualizado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_rede_equipamentos_ip UNIQUE (ip)
);

CREATE INDEX IF NOT EXISTS idx_rede_equipamentos_mac
    ON rede_equipamentos (mac);

CREATE INDEX IF NOT EXISTS idx_rede_equipamentos_status
    ON rede_equipamentos (status);

CREATE INDEX IF NOT EXISTS idx_rede_equipamentos_rede_id
    ON rede_equipamentos (rede_id);

CREATE INDEX IF NOT EXISTS idx_rede_equipamentos_rede_cidr
    ON rede_equipamentos (rede_cidr);

CREATE INDEX IF NOT EXISTS idx_rede_equipamentos_ultima_deteccao
    ON rede_equipamentos (ultima_deteccao DESC);


-- ------------------------------------------------------------
-- 3. HISTÓRICO DE MONITORAMENTO
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS rede_equipamentos_historico (
    id BIGSERIAL PRIMARY KEY,

    equipamento_id BIGINT
        REFERENCES rede_equipamentos(id)
        ON DELETE CASCADE,

    ip INET NOT NULL,
    mac MACADDR,
    hostname TEXT,

    status TEXT NOT NULL
        CHECK (status IN ('ONLINE', 'OFFLINE', 'DETECTADO', 'DESCONHECIDO')),

    latencia_ms NUMERIC(10,2),
    ttl INTEGER,

    coletado_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rede_equip_hist_equip_data
    ON rede_equipamentos_historico
    (equipamento_id, coletado_em DESC);

CREATE INDEX IF NOT EXISTS idx_rede_equip_hist_ip_data
    ON rede_equipamentos_historico
    (ip, coletado_em DESC);

CREATE INDEX IF NOT EXISTS idx_rede_equip_hist_data
    ON rede_equipamentos_historico
    (coletado_em DESC);


-- ------------------------------------------------------------
-- 4. EVENTOS / ALERTAS
-- Estrutura preparada para eventos do Guardian.
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS rede_eventos (
    id BIGSERIAL PRIMARY KEY,

    equipamento_id BIGINT
        REFERENCES rede_equipamentos(id)
        ON DELETE SET NULL,

    ip INET,
    tipo TEXT NOT NULL,

    nivel TEXT NOT NULL DEFAULT 'INFO'
        CHECK (nivel IN ('INFO', 'ATENCAO', 'CRITICO')),

    descricao TEXT,
    valor NUMERIC(12,2),
    unidade TEXT,

    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolvido_em TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_rede_eventos_data
    ON rede_eventos (criado_em DESC);

CREATE INDEX IF NOT EXISTS idx_rede_eventos_tipo
    ON rede_eventos (tipo);

CREATE INDEX IF NOT EXISTS idx_rede_eventos_nivel
    ON rede_eventos (nivel);

CREATE INDEX IF NOT EXISTS idx_rede_eventos_equipamento
    ON rede_eventos (equipamento_id);


-- ------------------------------------------------------------
-- 5. CONFIGURAÇÕES
-- Sem inserir valores específicos do ambiente.
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS rede_configuracoes (
    chave TEXT PRIMARY KEY,
    valor TEXT,
    descricao TEXT,
    atualizado_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ------------------------------------------------------------
-- 6. VIEW RESUMIDA PARA DASHBOARD
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW vw_rede_dashboard AS
SELECT
    COUNT(*) FILTER (WHERE ativo = TRUE) AS total_equipamentos,

    COUNT(*) FILTER (
        WHERE ativo = TRUE
          AND status = 'ONLINE'
    ) AS online,

    COUNT(*) FILTER (
        WHERE ativo = TRUE
          AND status = 'OFFLINE'
    ) AS offline,

    COUNT(*) FILTER (
        WHERE ativo = TRUE
          AND status = 'DETECTADO'
    ) AS detectados,

    ROUND(
        AVG(latencia_ms) FILTER (
            WHERE ativo = TRUE
              AND status = 'ONLINE'
              AND latencia_ms IS NOT NULL
        ),
        2
    ) AS latencia_media,

    COUNT(*) FILTER (
        WHERE ativo = TRUE
          AND status = 'ONLINE'
          AND latencia_ms >= 100
    ) AS latencia_alta

FROM rede_equipamentos;

COMMIT;

-- ============================================================
-- FIM DA ESTRUTURA
-- ============================================================
