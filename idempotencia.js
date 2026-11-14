// Evita executar duas vezes a mesma gravação reenviada pelo app (fila offline ou falha de rede após o envio).
// O app manda o cabeçalho X-Idempotency-Key; repetindo a chave, devolvemos a resposta já registrada.
// Mantenha este arquivo idêntico nas APIs de QA e Produção.
const METODOS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function idempotencia(prisma) {
  return async (req, res, next) => {
    const cabecalho = req.headers["x-idempotency-key"];
    if (!cabecalho || !METODOS.has(req.method)) return next();
    const chave = String(cabecalho).slice(0, 100);

    try {
      const existente = await prisma.idempotencyKey.findUnique({ where: { chave } });
      if (existente) return res.status(existente.status).json(existente.resposta ?? {});
    } catch (erro) {
      console.error("Erro ao consultar idempotência:", erro.message);
      return next();
    }

    const jsonOriginal = res.json.bind(res);
    res.json = (corpo) => {
      if (res.statusCode >= 200 && res.statusCode < 300) {
        let resposta = {};
        try {
          resposta = corpo === undefined ? {} : JSON.parse(JSON.stringify(corpo));
        } catch (e) {
          /* corpo não serializável: guarda vazio */
        }
        prisma.idempotencyKey
          .create({
            data: {
              chave,
              metodo: req.method,
              rota: String(req.originalUrl).slice(0, 200),
              status: res.statusCode,
              resposta,
            },
          })
          .catch(() => {});
      }
      return jsonOriginal(corpo);
    };
    next();
  };
}

module.exports = { idempotencia };
