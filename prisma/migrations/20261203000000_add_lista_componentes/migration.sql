-- CreateTable
CREATE TABLE "ListaComponentes" (
    "id" SERIAL NOT NULL,
    "nome" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ListaComponentes_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ListaComponentesItem" (
    "id" SERIAL NOT NULL,
    "listaId" INTEGER NOT NULL,
    "estoqueId" INTEGER,
    "nome" TEXT NOT NULL,
    "valorExtra" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "exclusivo" BOOLEAN NOT NULL DEFAULT false,
    "base" BOOLEAN NOT NULL DEFAULT false,
    "consomeQtd" INTEGER NOT NULL DEFAULT 1,

    CONSTRAINT "ListaComponentesItem_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "ListaComponentesItem_listaId_idx" ON "ListaComponentesItem"("listaId");

-- CreateIndex
CREATE INDEX "ListaComponentesItem_estoqueId_idx" ON "ListaComponentesItem"("estoqueId");

-- AddForeignKey
ALTER TABLE "ListaComponentesItem" ADD CONSTRAINT "ListaComponentesItem_listaId_fkey" FOREIGN KEY ("listaId") REFERENCES "ListaComponentes"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ListaComponentesItem" ADD CONSTRAINT "ListaComponentesItem_estoqueId_fkey" FOREIGN KEY ("estoqueId") REFERENCES "Estoque"("id") ON DELETE SET NULL ON UPDATE CASCADE;
