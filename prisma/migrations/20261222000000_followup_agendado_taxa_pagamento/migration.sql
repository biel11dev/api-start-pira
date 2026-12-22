-- AlterTable
ALTER TABLE "Estoque" ADD COLUMN "followUpInicio" TIMESTAMP(3),
ADD COLUMN "followUpIntervaloDias" INTEGER;

-- AlterTable
ALTER TABLE "PdvFormaPagamento" ADD COLUMN "taxaPercentual" DOUBLE PRECISION NOT NULL DEFAULT 0;

-- AlterTable
ALTER TABLE "Sale" ADD COLUMN "taxaPagamentoValor" DOUBLE PRECISION NOT NULL DEFAULT 0;
