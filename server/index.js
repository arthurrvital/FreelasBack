import "dotenv/config";
import express from "express";
import cors from "cors";
import { PrismaClient } from "@prisma/client";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import multer from "multer";
import path from "path";
import { fileURLToPath } from "url";
import fs from "fs";
import { Resend } from "resend";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const prisma = new PrismaClient();
const app = express();
const resend = new Resend(process.env.RESEND_API_KEY);

app.use(cors());
app.use(express.json());
app.use((req, res, next) => {
  console.log(`📥 ${req.method} ${req.path}`);
  console.log('Headers:', req.headers);
  next();
});
app.use("/uploads", express.static(path.join(__dirname, "..", "uploads")));

// --------------------- CONFIGURAÇÃO MULTER ---------------------

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const uploadPath = path.join(__dirname, "..", "uploads");
    if (!fs.existsSync(uploadPath)) {
      fs.mkdirSync(uploadPath, { recursive: true });
    }
    cb(null, uploadPath);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + "-" + Math.round(Math.random() * 1e9);
    cb(null, uniqueSuffix + path.extname(file.originalname));
  },
});

const fileFilter = (req, file, cb) => {
  const allowedTypes = /jpeg|jpg|png|gif|webp/;
  const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
  const mimetype = allowedTypes.test(file.mimetype);

  if (mimetype && extname) {
    return cb(null, true);
  } else {
    cb(new Error("Apenas imagens são permitidas (jpeg, jpg, png, gif, webp)"));
  }
};

const upload = multer({
  storage: storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: fileFilter,
});

// --------------------- MIDDLEWARE ---------------------

const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "Token não fornecido" });

  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || "segredo");
    req.user = decoded;
    req.userId = decoded.userId || decoded.id;
    next();
  } catch (err) {
    res.status(401).json({ error: "Token inválido" });
  }
};

const authMiddleware = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "Token não fornecido" });

  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || "segredo");
    req.user = decoded;
    req.userId = decoded.userId || decoded.id; // ← ESTA LINHA É IMPORTANTE
    next();
  } catch (err) {
    res.status(401).json({ error: "Token inválido" });
  }
};

// --------------------- ROTAS ---------------------
// --------------------- FUNÇÃO PARA GERAR TOKEN ---------------------

app.get("/", (req, res) => {
  res.json({ message: "API FREELAS SJDR funcionando 🚀" });
});

// --------------------- USUÁRIOS ---------------------

app.post("/register", async (req, res) => {
  const { name, email, password, type, accountType, phone, whatsapp } = req.body;
  
  if (!name || !email || !password)
    return res.status(400).json({ error: "Nome, email e senha são obrigatórios" });

  try {
    // Verificar se email já existe
    const existingUser = await prisma.user.findUnique({
      where: { email }
    });

    if (existingUser) {
      return res.status(400).json({ error: "Email já cadastrado" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    
    const user = await prisma.user.create({
      data: { 
        name, 
        email, 
        password: hashedPassword, 
        type: accountType || type,
        phone: phone || null,
        whatsapp: whatsapp || null,
      },
    });

    // CRIAR TOKEN JWT
    const token = jwt.sign(
      { userId: user.id, email: user.email, type: user.type },
      process.env.JWT_SECRET || "segredo",
      { expiresIn: '7d' }
    );

    res.json({ 
      token,
      user: {
        id: user.id, 
        name: user.name, 
        email: user.email, 
        type: user.type,
        phone: user.phone,
        whatsapp: user.whatsapp,
      }
    });
  } catch (err) {
    console.error('Erro ao registrar usuário:', err);
    res.status(500).json({ error: "Erro ao criar usuário" });
  }
});

app.post("/users/login", async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: "Email e senha obrigatórios" });

  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) return res.status(404).json({ error: "Usuário não encontrado" });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ error: "Senha incorreta" });

    const token = jwt.sign(
      { userId: user.id, id: user.id, type: user.type }, 
      process.env.JWT_SECRET || "segredo",
      { expiresIn: "7d" }
    );

    res.json({ 
      token, 
      user: { 
        id: user.id, 
        name: user.name, 
        email: user.email, 
        type: user.type,
        avatar: user.avatar,
        phone: user.phone,
        whatsapp: user.whatsapp,
      } 
    });
  } catch (err) {
    res.status(500).json({ error: "Erro ao fazer login", details: err.message });
  }
});

app.post("/users/avatar", authenticate, upload.single("avatar"), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: "Nenhuma imagem foi enviada" });
  }

  try {
    const avatarUrl = `/uploads/${req.file.filename}`;
    
    const user = await prisma.user.update({
      where: { id: req.user.id },
      data: { avatar: avatarUrl },
    });

    res.json({ 
      message: "Foto de perfil atualizada com sucesso",
      avatar: user.avatar 
    });
  } catch (err) {
    res.status(500).json({ error: "Erro ao atualizar foto de perfil", details: err.message });
  }
});

app.get("/users/me", authenticate, async (req, res) => {
  try {
    const user = await prisma.user.findUnique({
      where: { id: req.user.id },
      select: {
        id: true,
        name: true,
        email: true,
        type: true,
        avatar: true,
        phone: true,
        whatsapp: true,
        createdAt: true,
      },
    });
    res.json(user);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar perfil" });
  }
});

// Atualizar dados do usuário
app.put("/users/me", authenticate, async (req, res) => {
  const { name, phone, whatsapp } = req.body;

  try {
    const user = await prisma.user.update({
      where: { id: req.user.id },
      data: {
        ...(name && { name }),
        ...(phone !== undefined && { phone }),
        ...(whatsapp !== undefined && { whatsapp }),
      },
      select: {
        id: true,
        name: true,
        email: true,
        type: true,
        avatar: true,
        phone: true,
        whatsapp: true,
      },
    });
    res.json(user);
  } catch (err) {
    res.status(500).json({ error: "Erro ao atualizar perfil", details: err.message });
  }
});

// Função para gerar código de 6 dígitos
function generateResetToken() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

// --------------------- RECUPERAÇÃO DE SENHA ---------------------

// Solicitar recuperação de senha
app.post("/password/forgot", async (req, res) => {
  const { email } = req.body;
  
  if (!email) {
    return res.status(400).json({ error: "Email é obrigatório" });
  }

  try {
    const user = await prisma.user.findUnique({ where: { email } });
    
    if (!user) {
      return res.json({ 
        message: "Se o email existir, você receberá instruções para redefinir sua senha" 
      });
    }

    const token = generateResetToken();
    const expiresAt = new Date();
    expiresAt.setHours(expiresAt.getHours() + 1);

    await prisma.passwordReset.create({
      data: {
        email,
        token,
        expiresAt,
      },
    });

    try {
      await resend.emails.send({
        from: 'Freelas SJDR <onboarding@resend.dev>',
        to: email,
        subject: 'Recuperação de Senha - Freelas SJDR',
        html: `
          <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
            <h2 style="color: #333;">Recuperação de Senha</h2>
            <p>Olá, ${user.name}!</p>
            <p>Você solicitou a recuperação de senha da sua conta no Freelas SJDR.</p>
            <p>Use o código abaixo para redefinir sua senha:</p>
            <div style="background-color: #f5f5f5; padding: 20px; text-align: center; font-size: 32px; font-weight: bold; letter-spacing: 8px; margin: 20px 0;">
              ${token}
            </div>
            <p style="color: #666;">Este código expira em 1 hora.</p>
            <p style="color: #666;">Se você não solicitou esta recuperação, ignore este email.</p>
            <hr style="margin: 30px 0; border: none; border-top: 1px solid #ddd;">
            <p style="color: #999; font-size: 12px;">Freelas SJDR - Plataforma de Serviços</p>
          </div>
        `,
      });

      res.json({ 
        message: "Email de recuperação enviado com sucesso! Verifique sua caixa de entrada." 
      });
    } catch (emailError) {
      console.error('Erro ao enviar email:', emailError);
      res.status(500).json({ 
        error: "Erro ao enviar email de recuperação",
        details: emailError.message 
      });
    }

  } catch (err) {
    res.status(500).json({ 
      error: "Erro ao processar recuperação de senha",
      details: err.message 
    });
  }
});

// Verificar token e redefinir senha
app.post("/password/reset", async (req, res) => {
  const { token, newPassword } = req.body;

  if (!token || !newPassword) {
    return res.status(400).json({ error: "Token e nova senha são obrigatórios" });
  }

  if (newPassword.length < 6) {
    return res.status(400).json({ error: "A senha deve ter no mínimo 6 caracteres" });
  }

  try {
    const resetToken = await prisma.passwordReset.findUnique({
      where: { token },
    });

    if (!resetToken) {
      return res.status(400).json({ error: "Token inválido" });
    }

    if (resetToken.used) {
      return res.status(400).json({ error: "Este token já foi utilizado" });
    }

    if (new Date() > resetToken.expiresAt) {
      return res.status(400).json({ error: "Token expirado. Solicite um novo código" });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);
    await prisma.user.update({
      where: { email: resetToken.email },
      data: { password: hashedPassword },
    });

    await prisma.passwordReset.update({
      where: { token },
      data: { used: true },
    });

    res.json({ message: "Senha redefinida com sucesso! Você já pode fazer login." });

  } catch (err) {
    res.status(500).json({ 
      error: "Erro ao redefinir senha",
      details: err.message 
    });
  }
});

// --------------------- AVALIAÇÕES (REVIEWS) ---------------------

// Criar avaliação para um prestador
app.post("/providers/:id/reviews", authenticate, async (req, res) => {
  const { id } = req.params;
  const { rating, comment } = req.body;

  if (!rating) {
    return res.status(400).json({ error: "Avaliação (rating) é obrigatória" });
  }

  if (rating < 1 || rating > 5) {
    return res.status(400).json({ error: "Avaliação deve ser entre 1 e 5" });
  }

  try {
    const provider = await prisma.provider.findUnique({ where: { id: parseInt(id) } });
    if (!provider) return res.status(404).json({ error: "Prestador não encontrado" });

    // Verificar se já avaliou este prestador
    const existingReview = await prisma.review.findFirst({
      where: {
        providerId: parseInt(id),
        userId: req.user.id,
      },
    });

    if (existingReview) {
      return res.status(400).json({ error: "Você já avaliou este prestador" });
    }

    const review = await prisma.review.create({
      data: {
        providerId: parseInt(id),
        userId: req.user.id,
        rating: parseInt(rating),
        comment: comment || null,
      },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            avatar: true,
          },
        },
      },
    });

    res.json({ message: "Avaliação criada com sucesso", review });
  } catch (err) {
    res.status(500).json({ error: "Erro ao criar avaliação", details: err.message });
  }
});

// Listar avaliações de um prestador
app.get("/providers/:id/reviews", async (req, res) => {
  const { id } = req.params;

  try {
    const reviews = await prisma.review.findMany({
      where: { providerId: parseInt(id) },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            avatar: true,
          },
        },
      },
      orderBy: { createdAt: "desc" },
    });

    // Calcular média de avaliações
    const totalRating = reviews.reduce((sum, review) => sum + review.rating, 0);
    const averageRating = reviews.length > 0 ? (totalRating / reviews.length).toFixed(1) : 0;

    res.json({
      reviews,
      totalReviews: reviews.length,
      averageRating: parseFloat(averageRating),
    });
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar avaliações" });
  }
});

// Editar própria avaliação
app.put("/reviews/:id", authenticate, async (req, res) => {
  const { id } = req.params;
  const { rating, comment } = req.body;

  try {
    const review = await prisma.review.findUnique({ where: { id: parseInt(id) } });
    if (!review) return res.status(404).json({ error: "Avaliação não encontrada" });
    if (review.userId !== req.user.id) {
      return res.status(403).json({ error: "Você só pode editar suas próprias avaliações" });
    }

    if (rating && (rating < 1 || rating > 5)) {
      return res.status(400).json({ error: "Avaliação deve ser entre 1 e 5" });
    }

    const updated = await prisma.review.update({
      where: { id: parseInt(id) },
      data: {
        ...(rating && { rating: parseInt(rating) }),
        ...(comment !== undefined && { comment }),
      },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            avatar: true,
          },
        },
      },
    });

    res.json({ message: "Avaliação atualizada com sucesso", review: updated });
  } catch (err) {
    res.status(500).json({ error: "Erro ao atualizar avaliação", details: err.message });
  }
});

// Deletar própria avaliação
app.delete("/reviews/:id", authenticate, async (req, res) => {
  const { id } = req.params;

  try {
    const review = await prisma.review.findUnique({ where: { id: parseInt(id) } });
    if (!review) return res.status(404).json({ error: "Avaliação não encontrada" });
    if (review.userId !== req.user.id) {
      return res.status(403).json({ error: "Você só pode deletar suas próprias avaliações" });
    }

    await prisma.review.delete({ where: { id: parseInt(id) } });
    res.json({ message: "Avaliação deletada com sucesso" });
  } catch (err) {
    res.status(500).json({ error: "Erro ao deletar avaliação", details: err.message });
  }
});

// Listar minhas avaliações (que EU fiz)
app.get("/my-reviews", authenticate, async (req, res) => {
  try {
    const reviews = await prisma.review.findMany({
      where: { userId: req.user.id },
      include: {
        provider: {
          include: {
            user: {
              select: {
                id: true,
                name: true,
                avatar: true,
              },
            },
          },
        },
      },
      orderBy: { createdAt: "desc" },
    });

    res.json(reviews);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar suas avaliações" });
  }
});

// --------------------- PRESTADORES ---------------------

app.post("/providers", authenticate, async (req, res) => {
  const { category, bio, priceMin, priceMax, city, experience } = req.body;
  if (!category) return res.status(400).json({ error: "Categoria é obrigatória" });

  try {
    const provider = await prisma.provider.create({
      data: {
        userId: req.user.id,
        category,
        bio: bio || null,
        priceMin: priceMin ? parseFloat(priceMin) : null,
        priceMax: priceMax ? parseFloat(priceMax) : null,
        city: city || null,
        experience: experience || null,
      },
      include: { user: true },
    });
    res.json(provider);
  } catch (err) {
    res.status(400).json({ error: "Erro ao criar prestador", details: err.message });
  }
});

// Listar prestadores com filtros
app.get("/providers", async (req, res) => {
  const { category, city, available, minPrice, maxPrice } = req.query;

  try {
    const where = {};
    if (category) where.category = category;
    if (city) {
      where.city = {
       contains: decodeURIComponent(city),
  };
}
    if (available !== undefined) where.available = available === 'true';
    if (minPrice) where.priceMin = { gte: parseFloat(minPrice) };
    if (maxPrice) where.priceMax = { lte: parseFloat(maxPrice) };

    const providers = await prisma.provider.findMany({ 
      where,
      include: { 
        user: {
          select: {
            id: true,
            name: true,
            email: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
        photos: true,
      },
      orderBy: { createdAt: 'desc' },
    });
    res.json(providers);
  } catch (err) {
  console.error('Erro completo:', err);
  res.status(500).json({ 
    error: "Erro ao buscar prestadores",
    details: err.message 
  });
}
});

// Buscar categorias únicas
app.get("/categories", async (req, res) => {
  try {
    const providers = await prisma.provider.findMany({
      select: { category: true },
      distinct: ['category'],
    });
    const categories = providers.map(p => p.category).filter(Boolean);
    res.json(categories);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar categorias" });
  }
});

app.get("/providers/:id", async (req, res) => {
  const { id } = req.params;

  try {
    const provider = await prisma.provider.findUnique({
      where: { id: parseInt(id) },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            email: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
        photos: true,
      },
    });

    if (!provider) {
      return res.status(404).json({ error: "Prestador não encontrado" });
    }

    res.json(provider);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar prestador" });
  }
});

app.put("/providers/:id", authenticate, async (req, res) => {
  const { id } = req.params;
  const { category, bio, priceMin, priceMax, available, city, experience } = req.body;

  try {
    const provider = await prisma.provider.findUnique({ where: { id: parseInt(id) } });
    if (!provider) return res.status(404).json({ error: "Prestador não encontrado" });
    if (provider.userId !== req.user.id) return res.status(403).json({ error: "Não autorizado" });

    const updated = await prisma.provider.update({
      where: { id: parseInt(id) },
      data: {
        ...(category && { category }),
        ...(bio !== undefined && { bio }),
        ...(priceMin !== undefined && { priceMin: priceMin ? parseFloat(priceMin) : null }),
        ...(priceMax !== undefined && { priceMax: priceMax ? parseFloat(priceMax) : null }),
        ...(available !== undefined && { available }),
        ...(city !== undefined && { city }),
        ...(experience !== undefined && { experience }),
      },
      include: { user: true, photos: true },
    });
    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: "Erro ao atualizar prestador", details: err.message });
  }
});

app.delete("/providers/:id", authenticate, async (req, res) => {
  const { id } = req.params;

  try {
    const provider = await prisma.provider.findUnique({ where: { id: parseInt(id) } });
    if (!provider) return res.status(404).json({ error: "Prestador não encontrado" });
    if (provider.userId !== req.user.id) return res.status(403).json({ error: "Não autorizado" });

    await prisma.provider.delete({ where: { id: parseInt(id) } });
    res.json({ message: "Prestador deletado com sucesso" });
  } catch (err) {
    res.status(500).json({ error: "Erro ao deletar prestador", details: err.message });
  }
});
// --------------------- FOTOS DO PORTFÓLIO ---------------------

app.post("/providers/:id/photos", authenticate, upload.single("photo"), async (req, res) => {
  const { id } = req.params;
  const { caption } = req.body;

  if (!req.file) {
    return res.status(400).json({ error: "Nenhuma imagem foi enviada" });
  }

  try {
    const provider = await prisma.provider.findUnique({ where: { id: parseInt(id) } });
    if (!provider) return res.status(404).json({ error: "Prestador não encontrado" });
    if (provider.userId !== req.user.id) return res.status(403).json({ error: "Não autorizado" });

    const photoUrl = `/uploads/${req.file.filename}`;
    
    const photo = await prisma.photo.create({
      data: {
        providerId: parseInt(id),
        url: photoUrl,
        caption: caption || null,
      },
    });

    res.json({ 
      message: "Foto adicionada ao portfólio com sucesso",
      photo 
    });
  } catch (err) {
    res.status(500).json({ error: "Erro ao adicionar foto", details: err.message });
  }
});

app.get("/providers/:id/photos", async (req, res) => {
  const { id } = req.params;

  try {
    const photos = await prisma.photo.findMany({
      where: { providerId: parseInt(id) },
      orderBy: { createdAt: "desc" },
    });
    res.json(photos);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar fotos" });
  }
});

app.delete("/photos/:id", authenticate, async (req, res) => {
  const { id } = req.params;

  try {
    const photo = await prisma.photo.findUnique({
      where: { id: parseInt(id) },
      include: { provider: true },
    });

    if (!photo) return res.status(404).json({ error: "Foto não encontrada" });
    if (photo.provider.userId !== req.user.id) {
      return res.status(403).json({ error: "Não autorizado" });
    }

    const filePath = path.join(__dirname, "..", photo.url);
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }

    await prisma.photo.delete({ where: { id: parseInt(id) } });
    res.json({ message: "Foto deletada com sucesso" });
  } catch (err) {
    res.status(500).json({ error: "Erro ao deletar foto", details: err.message });
  }
});

// --------------------- JOBS (TRABALHOS) ---------------------

app.post("/jobs", authenticate, async (req, res) => {
  const { title, description, category, budget, city } = req.body;
  
  if (!title || !description || !category) {
    return res.status(400).json({ error: "Título, descrição e categoria são obrigatórios" });
  }

  try {
    const job = await prisma.job.create({
      data: {
        title,
        description,
        category,
        budget: budget ? parseFloat(budget) : null,
        city: city || null,
        userId: req.user.id,
      },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            email: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
      },
    });
    
    res.json(job);
  } catch (err) {
    res.status(500).json({ error: "Erro ao criar job", details: err.message });
  }
});

app.get("/jobs", async (req, res) => {
  const { status, category, city } = req.query;
  
  try {
    const where = {};
    if (status) where.status = status;
    if (category) where.category = category;
    if (city) where.city = { contains: city, mode: 'insensitive' };

    const jobs = await prisma.job.findMany({
      where,
      include: {
        user: {
          select: {
            id: true,
            name: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
        proposals: {
          include: {
            user: {
              select: {
                id: true,
                name: true,
                avatar: true,
              },
            },
          },
        },
      },
      orderBy: { createdAt: "desc" },
    });
    
    res.json(jobs);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar jobs" });
  }
});

app.get("/jobs/:id", async (req, res) => {
  const { id } = req.params;

  try {
    const job = await prisma.job.findUnique({
      where: { id: parseInt(id) },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            email: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
        proposals: {
          include: {
            user: {
              select: {
                id: true,
                name: true,
                avatar: true,
                phone: true,
                whatsapp: true,
              },
            },
          },
          orderBy: { createdAt: "desc" },
        },
      },
    });

    if (!job) {
      return res.status(404).json({ error: "Job não encontrado" });
    }

    res.json(job);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar job" });
  }
});

app.put("/jobs/:id", authenticate, async (req, res) => {
  const { id } = req.params;
  const { title, description, category, budget, city, status } = req.body;

  try {
    const job = await prisma.job.findUnique({ where: { id: parseInt(id) } });
    if (!job) return res.status(404).json({ error: "Job não encontrado" });
    if (job.userId !== req.user.id) return res.status(403).json({ error: "Não autorizado" });

    const updated = await prisma.job.update({
      where: { id: parseInt(id) },
      data: {
        ...(title && { title }),
        ...(description && { description }),
        ...(category && { category }),
        ...(budget !== undefined && { budget: budget ? parseFloat(budget) : null }),
        ...(city !== undefined && { city }),
        ...(status && { status }),
      },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
        proposals: true,
      },
    });
    
    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: "Erro ao atualizar job", details: err.message });
  }
});

app.delete("/jobs/:id", authenticate, async (req, res) => {
  const { id } = req.params;

  try {
    const job = await prisma.job.findUnique({ where: { id: parseInt(id) } });
    if (!job) return res.status(404).json({ error: "Job não encontrado" });
    if (job.userId !== req.user.id) return res.status(403).json({ error: "Não autorizado" });

    await prisma.job.delete({ where: { id: parseInt(id) } });
    res.json({ message: "Job deletado com sucesso" });
  } catch (err) {
    res.status(500).json({ error: "Erro ao deletar job", details: err.message });
  }
});

// --------------------- PROPOSTAS ---------------------

app.post("/jobs/:jobId/proposals", authenticate, async (req, res) => {
  const { jobId } = req.params;
  const { price, description, deadline } = req.body;

  if (!price || !description) {
    return res.status(400).json({ error: "Preço e descrição são obrigatórios" });
  }

  try {
    const job = await prisma.job.findUnique({ where: { id: parseInt(jobId) } });
    if (!job) return res.status(404).json({ error: "Job não encontrado" });
    if (job.status !== "aberto") {
      return res.status(400).json({ error: "Este job não está mais aceitando propostas" });
    }

    const existingProposal = await prisma.proposal.findFirst({
      where: {
        jobId: parseInt(jobId),
        userId: req.user.id,
      },
    });

    if (existingProposal) {
      return res.status(400).json({ error: "Você já enviou uma proposta para este job" });
    }

    const proposal = await prisma.proposal.create({
      data: {
        jobId: parseInt(jobId),
        userId: req.user.id,
        price: parseFloat(price),
        description,
        deadline: deadline || null,
      },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
        job: {
          select: {
            id: true,
            title: true,
          },
        },
      },
    });

    res.json(proposal);
  } catch (err) {
    res.status(500).json({ error: "Erro ao criar proposta", details: err.message });
  }
});

app.get("/jobs/:jobId/proposals", async (req, res) => {
  const { jobId } = req.params;

  try {
    const proposals = await prisma.proposal.findMany({
      where: { jobId: parseInt(jobId) },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
      },
      orderBy: { createdAt: "desc" },
    });

    res.json(proposals);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar propostas" });
  }
});

app.put("/proposals/:id/accept", authenticate, async (req, res) => {
  const { id } = req.params;

  try {
    const proposal = await prisma.proposal.findUnique({
      where: { id: parseInt(id) },
      include: { job: true },
    });

    if (!proposal) return res.status(404).json({ error: "Proposta não encontrada" });
    if (proposal.job.userId !== req.user.id) {
      return res.status(403).json({ error: "Apenas o dono do job pode aceitar propostas" });
    }

    const updatedProposal = await prisma.proposal.update({
      where: { id: parseInt(id) },
      data: { status: "aceita" },
    });

    await prisma.job.update({
      where: { id: proposal.jobId },
      data: { status: "em_andamento" },
    });

    await prisma.proposal.updateMany({
      where: {
        jobId: proposal.jobId,
        id: { not: parseInt(id) },
        status: "pendente",
      },
      data: { status: "recusada" },
    });

    res.json({ message: "Proposta aceita com sucesso", proposal: updatedProposal });
  } catch (err) {
    res.status(500).json({ error: "Erro ao aceitar proposta", details: err.message });
  }
});

app.put("/proposals/:id/reject", authenticate, async (req, res) => {
  const { id } = req.params;

  try {
    const proposal = await prisma.proposal.findUnique({
      where: { id: parseInt(id) },
      include: { job: true },
    });

    if (!proposal) return res.status(404).json({ error: "Proposta não encontrada" });
    if (proposal.job.userId !== req.user.id) {
      return res.status(403).json({ error: "Apenas o dono do job pode recusar propostas" });
    }

    const updatedProposal = await prisma.proposal.update({
      where: { id: parseInt(id) },
      data: { status: "recusada" },
    });

    res.json({ message: "Proposta recusada", proposal: updatedProposal });
  } catch (err) {
    res.status(500).json({ error: "Erro ao recusar proposta", details: err.message });
  }
});

app.get("/my-proposals", authenticate, async (req, res) => {
  try {
    const proposals = await prisma.proposal.findMany({
      where: { userId: req.user.id },
      include: {
        job: {
          include: {
            user: {
              select: {
                id: true,
                name: true,
                avatar: true,
                phone: true,
                whatsapp: true,
              },
            },
          },
        },
      },
      orderBy: { createdAt: "desc" },
    });

    res.json(proposals);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar suas propostas" });
  }
});

app.get("/my-jobs", authenticate, async (req, res) => {
  try {
    const jobs = await prisma.job.findMany({
      where: { userId: req.user.id },
      include: {
        proposals: {
          include: {
            user: {
              select: {
                id: true,
                name: true,
                avatar: true,
                phone: true,
                whatsapp: true,
              },
            },
          },
        },
      },
      orderBy: { createdAt: "desc" },
    });

    res.json(jobs);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar seus jobs" });
  }
});

// --------------------- DASHBOARD / ESTATÍSTICAS ---------------------

// Dashboard do usuário logado
app.get("/dashboard", authenticate, async (req, res) => {
  try {
    const user = await prisma.user.findUnique({
      where: { id: req.user.id },
      select: { type: true },
    });

    if (user.type === "prestador") {
      // Estatísticas para PRESTADOR
      
      // Total de propostas enviadas
      const totalProposals = await prisma.proposal.count({
        where: { userId: req.user.id },
      });

      // Total de propostas aceitas
      const acceptedProposals = await prisma.proposal.count({
        where: {
          userId: req.user.id,
          status: "aceita",
        },
      });

      // Buscar provider do usuário
      const provider = await prisma.provider.findFirst({
        where: { userId: req.user.id },
      });

      let averageRating = 0;
      let totalReviews = 0;
      let rankingPosition = null;

      if (provider) {
        // Média de avaliações
        const reviews = await prisma.review.findMany({
          where: { providerId: provider.id },
        });

        if (reviews.length > 0) {
          const totalRating = reviews.reduce((sum, review) => sum + review.rating, 0);
          averageRating = parseFloat((totalRating / reviews.length).toFixed(1));
        }
        totalReviews = reviews.length;

        // Posição no ranking da categoria
        const providersInCategory = await prisma.provider.findMany({
          where: { category: provider.category },
          include: {
            reviews: true,
          },
        });

        // Calcular média de cada prestador e ordenar
        const providersWithAvg = providersInCategory.map(p => {
          const reviewCount = p.reviews.length;
          const avg = reviewCount > 0
            ? p.reviews.reduce((sum, r) => sum + r.rating, 0) / reviewCount
            : 0;
          return { id: p.id, average: avg, reviewCount };
        });

        providersWithAvg.sort((a, b) => {
          if (b.average !== a.average) return b.average - a.average;
          return b.reviewCount - a.reviewCount;
        });

        rankingPosition = providersWithAvg.findIndex(p => p.id === provider.id) + 1;
      }

      // Taxa de sucesso
      const successRate = totalProposals > 0
        ? parseFloat(((acceptedProposals / totalProposals) * 100).toFixed(1))
        : 0;

      res.json({
        type: "prestador",
        stats: {
          totalProposals,
          acceptedProposals,
          rejectedProposals: totalProposals - acceptedProposals,
          successRate: `${successRate}%`,
          averageRating,
          totalReviews,
          rankingPosition: rankingPosition || "N/A",
        },
      });

    } else {
      // Estatísticas para CONTRATANTE

      // Total de jobs criados
      const totalJobs = await prisma.job.count({
        where: { userId: req.user.id },
      });

      // Jobs por status
      const openJobs = await prisma.job.count({
        where: { userId: req.user.id, status: "aberto" },
      });

      const inProgressJobs = await prisma.job.count({
        where: { userId: req.user.id, status: "em_andamento" },
      });

      const completedJobs = await prisma.job.count({
        where: { userId: req.user.id, status: "concluido" },
      });

      // Total de propostas recebidas
      const jobs = await prisma.job.findMany({
        where: { userId: req.user.id },
        include: { proposals: true },
      });

      const totalProposalsReceived = jobs.reduce((sum, job) => sum + job.proposals.length, 0);

      // Média de orçamento
      const jobsWithBudget = await prisma.job.findMany({
        where: {
          userId: req.user.id,
          budget: { not: null },
        },
        select: { budget: true },
      });

      const averageBudget = jobsWithBudget.length > 0
        ? parseFloat((jobsWithBudget.reduce((sum, job) => sum + job.budget, 0) / jobsWithBudget.length).toFixed(2))
        : 0;

      res.json({
        type: "contratante",
        stats: {
          totalJobs,
          openJobs,
          inProgressJobs,
          completedJobs,
          totalProposalsReceived,
          averageProposalsPerJob: totalJobs > 0 
            ? parseFloat((totalProposalsReceived / totalJobs).toFixed(1)) 
            : 0,
          averageBudget,
        },
      });
    }

  } catch (err) {
    res.status(500).json({ 
      error: "Erro ao buscar estatísticas",
      details: err.message 
    });
  }
});

// Ranking de prestadores por categoria
app.get("/ranking/:category", async (req, res) => {
  const { category } = req.params;

  try {
    const providers = await prisma.provider.findMany({
      where: { category },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            avatar: true,
          },
        },
        reviews: true,
        _count: {
          select: {
            reviews: true,
          },
        },
      },
    });

    // Calcular média e ordenar
    const ranking = providers.map(provider => {
      const reviewCount = provider.reviews.length;
      const averageRating = reviewCount > 0
        ? parseFloat((provider.reviews.reduce((sum, r) => sum + r.rating, 0) / reviewCount).toFixed(1))
        : 0;

      return {
        id: provider.id,
        name: provider.user.name,
        avatar: provider.user.avatar,
        category: provider.category,
        city: provider.city,
        averageRating,
        totalReviews: reviewCount,
      };
    });

    ranking.sort((a, b) => {
      if (b.averageRating !== a.averageRating) return b.averageRating - a.averageRating;
      return b.totalReviews - a.totalReviews;
    });

    res.json({
      category,
      ranking: ranking.slice(0, 10), // Top 10
    });

  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar ranking" });
  }
});

// --------------------- FAVORITOS ---------------------

// Adicionar prestador aos favoritos
app.post("/favorites/:providerId", authenticate, async (req, res) => {
  const { providerId } = req.params;

  try {
    const provider = await prisma.provider.findUnique({
      where: { id: parseInt(providerId) },
    });

    if (!provider) {
      return res.status(404).json({ error: "Prestador não encontrado" });
    }

    // Verificar se já está nos favoritos
    const existingFavorite = await prisma.favorite.findUnique({
      where: {
        userId_providerId: {
          userId: req.user.id,
          providerId: parseInt(providerId),
        },
      },
    });

    if (existingFavorite) {
      return res.status(400).json({ error: "Prestador já está nos favoritos" });
    }

    const favorite = await prisma.favorite.create({
      data: {
        userId: req.user.id,
        providerId: parseInt(providerId),
      },
      include: {
        provider: {
          include: {
            user: {
              select: {
                id: true,
                name: true,
                avatar: true,
                phone: true,
                whatsapp: true,
              },
            },
          },
        },
      },
    });

    res.json({ message: "Prestador adicionado aos favoritos", favorite });
  } catch (err) {
    res.status(500).json({
      error: "Erro ao adicionar favorito",
      details: err.message,
    });
  }
});

// Listar meus favoritos
app.get("/favorites", authenticate, async (req, res) => {
  try {
    const favorites = await prisma.favorite.findMany({
      where: { userId: req.user.id },
      include: {
        provider: {
          include: {
            user: {
              select: {
                id: true,
                name: true,
                avatar: true,
                phone: true,
                whatsapp: true,
              },
            },
            reviews: true,
            photos: true,
          },
        },
      },
      orderBy: { createdAt: "desc" },
    });

    // Adicionar média de avaliações em cada prestador
    const favoritesWithRating = favorites.map(fav => {
      const reviews = fav.provider.reviews;
      const averageRating = reviews.length > 0
        ? parseFloat((reviews.reduce((sum, r) => sum + r.rating, 0) / reviews.length).toFixed(1))
        : 0;

      return {
        ...fav,
        provider: {
          ...fav.provider,
          averageRating,
          totalReviews: reviews.length,
        },
      };
    });

    res.json(favoritesWithRating);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar favoritos" });
  }
});

// Remover dos favoritos
app.delete("/favorites/:providerId", authenticate, async (req, res) => {
  const { providerId } = req.params;

  try {
    const favorite = await prisma.favorite.findUnique({
      where: {
        userId_providerId: {
          userId: req.user.id,
          providerId: parseInt(providerId),
        },
      },
    });

    if (!favorite) {
      return res.status(404).json({ error: "Favorito não encontrado" });
    }

    await prisma.favorite.delete({
      where: {
        userId_providerId: {
          userId: req.user.id,
          providerId: parseInt(providerId),
        },
      },
    });

    res.json({ message: "Prestador removido dos favoritos" });
  } catch (err) {
    res.status(500).json({
      error: "Erro ao remover favorito",
      details: err.message,
    });
  }
});

// Verificar se prestador está nos favoritos
app.get("/favorites/check/:providerId", authenticate, async (req, res) => {
  const { providerId } = req.params;

  try {
    const favorite = await prisma.favorite.findUnique({
      where: {
        userId_providerId: {
          userId: req.user.id,
          providerId: parseInt(providerId),
        },
      },
    });

    res.json({ isFavorite: !!favorite });
  } catch (err) {
    res.status(500).json({ error: "Erro ao verificar favorito" });
  }
});

// --------------------- VAGAS DE EMPREGO ---------------------

// Criar vaga (empresas)
app.post("/job-vacancies", authenticate, async (req, res) => {
  const { title, description, category, salary, workType, requirements, benefits, city } = req.body;

  if (!title || !description || !category) {
    return res.status(400).json({ error: "Título, descrição e categoria são obrigatórios" });
  }

  try {
    const vacancy = await prisma.jobVacancy.create({
      data: {
        companyId: req.user.id,
        title,
        description,
        category,
        salary: salary || null,
        workType: workType || null,
        requirements: requirements || null,
        benefits: benefits || null,
        city: city || null,
      },
      include: {
        company: {
          select: {
            id: true,
            name: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
      },
    });

    res.json(vacancy);
  } catch (err) {
    res.status(500).json({ error: "Erro ao criar vaga", details: err.message });
  }
});

// Listar todas as vagas (com filtros)
app.get("/job-vacancies", async (req, res) => {
  const { status, category, city } = req.query;

  try {
    const where = {};
    if (status) where.status = status;
    if (category) where.category = category;
    if (city) where.city = { contains: city, mode: "insensitive" };

    const vacancies = await prisma.jobVacancy.findMany({
      where,
      include: {
        company: {
          select: {
            id: true,
            name: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
      },
      orderBy: { createdAt: "desc" },
    });

    res.json(vacancies);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar vagas" });
  }
});

// Ver detalhes de uma vaga
app.get("/job-vacancies/:id", async (req, res) => {
  const { id } = req.params;

  try {
    const vacancy = await prisma.jobVacancy.findUnique({
      where: { id: parseInt(id) },
      include: {
        company: {
          select: {
            id: true,
            name: true,
            avatar: true,
            phone: true,
            whatsapp: true,
            email: true,
          },
        },
      },
    });

    if (!vacancy) {
      return res.status(404).json({ error: "Vaga não encontrada" });
    }

    res.json(vacancy);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar vaga" });
  }
});

// Listar minhas vagas (empresa)
app.get("/my-job-vacancies", authMiddleware, async (req, res) => {
  try {
    const vacancies = await prisma.jobVacancy.findMany({
      where: { companyId: req.user.id },
      orderBy: { createdAt: "desc" },
    });

    res.json(vacancies);
  } catch (err) {
    res.status(500).json({ error: "Erro ao buscar suas vagas" });
  }
});

// Atualizar vaga (só empresa dona pode)
app.put("/job-vacancies/:id", authenticate, async (req, res) => {
  const { id } = req.params;
  const { title, description, category, salary, workType, requirements, benefits, city, status } = req.body;

  try {
    const vacancy = await prisma.jobVacancy.findUnique({ where: { id: parseInt(id) } });
    if (!vacancy) return res.status(404).json({ error: "Vaga não encontrada" });
    if (vacancy.companyId !== req.user.id) {
      return res.status(403).json({ error: "Não autorizado" });
    }

    const updated = await prisma.jobVacancy.update({
      where: { id: parseInt(id) },
      data: {
        ...(title && { title }),
        ...(description && { description }),
        ...(category && { category }),
        ...(salary !== undefined && { salary }),
        ...(workType !== undefined && { workType }),
        ...(requirements !== undefined && { requirements }),
        ...(benefits !== undefined && { benefits }),
        ...(city !== undefined && { city }),
        ...(status && { status }),
      },
      include: {
        company: {
          select: {
            id: true,
            name: true,
            avatar: true,
            phone: true,
            whatsapp: true,
          },
        },
      },
    });

    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: "Erro ao atualizar vaga", details: err.message });
  }
});

// Deletar vaga (só empresa dona pode)
app.delete("/job-vacancies/:id", authenticate, async (req, res) => {
  const { id } = req.params;

  try {
    const vacancy = await prisma.jobVacancy.findUnique({ where: { id: parseInt(id) } });
    if (!vacancy) return res.status(404).json({ error: "Vaga não encontrada" });
    if (vacancy.companyId !== req.user.id) {
      return res.status(403).json({ error: "Não autorizado" });
    }

    await prisma.jobVacancy.delete({ where: { id: parseInt(id) } });
    res.json({ message: "Vaga deletada com sucesso" });
  } catch (err) {
    res.status(500).json({ error: "Erro ao deletar vaga", details: err.message });
  }
});

// Gerar link de WhatsApp para candidatura
app.get("/job-vacancies/:id/apply", async (req, res) => {
  const { id } = req.params;

  try {
    const vacancy = await prisma.jobVacancy.findUnique({
      where: { id: parseInt(id) },
      include: {
        company: {
          select: {
            name: true,
            whatsapp: true,
          },
        },
      },
    });

    if (!vacancy) {
      return res.status(404).json({ error: "Vaga não encontrada" });
    }

    if (!vacancy.company.whatsapp) {
      return res.status(400).json({ error: "Empresa não tem WhatsApp cadastrado" });
    }

    // Remover caracteres especiais do WhatsApp
    const phoneNumber = vacancy.company.whatsapp.replace(/\D/g, "");

    // Mensagem pré-preenchida
    const message = `Olá! Vi a vaga de *${vacancy.title}* no app Freelas SJDR e tenho interesse em me candidatar!`;

    // Link do WhatsApp
    const whatsappLink = `https://wa.me/55${phoneNumber}?text=${encodeURIComponent(message)}`;

    res.json({
      whatsappLink,
      company: vacancy.company.name,
      vacancy: vacancy.title,
    });
  } catch (err) {
    res.status(500).json({ error: "Erro ao gerar link de candidatura" });
  }
});

// --------------------- EMPRESAS ---------------------

// Criar perfil de empresa
app.post("/companies", authMiddleware, async (req, res) => {
  console.log("🎯 Rota /companies foi acessada!");
  console.log("User ID:", req.userId || req.user?.id);
  console.log("Body:", req.body);
  
  const { name, areaAtuacao, city, phone, whatsapp, description, website } = req.body;

  try {
    const userId = req.userId || req.user.id;
    
    const existingCompany = await prisma.company.findUnique({
      where: { userId: userId }
    });

    if (existingCompany) {
      return res.status(400).json({ error: "Usuário já possui uma empresa cadastrada" });
    }

    const company = await prisma.company.create({
      data: {
        userId: userId,
        name,
        areaAtuacao,
        city,
        phone,
        whatsapp: whatsapp || null,
        description: description || null,
        website: website || null,
      },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            email: true,
          }
        }
      }
    });

    res.status(201).json(company);
  } catch (err) {
    console.error('Erro ao criar empresa:', err);
    res.status(500).json({ error: "Erro ao criar empresa", details: err.message });
  }
});

// Listar empresas
app.get("/companies", async (req, res) => {
  const { city, areaAtuacao } = req.query;

  try {
    const where = {};
    if (city) where.city = { contains: decodeURIComponent(city) };
    if (areaAtuacao) where.areaAtuacao = { contains: decodeURIComponent(areaAtuacao) };

    const companies = await prisma.company.findMany({
      where,
      include: {
        user: {
          select: {
            id: true,
            name: true,
            email: true,
            avatar: true,
          }
        }
      },
      orderBy: { createdAt: 'desc' }
    });

    res.json(companies);
  } catch (err) {
    console.error('Erro ao buscar empresas:', err);
    res.status(500).json({ error: "Erro ao buscar empresas" });
  }
});

// Buscar empresa específica
app.get("/companies/:id", async (req, res) => {
  const { id } = req.params;

  try {
    const company = await prisma.company.findUnique({
      where: { id: parseInt(id) },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            email: true,
            avatar: true,
          }
        }
      }
    });

    if (!company) {
      return res.status(404).json({ error: "Empresa não encontrada" });
    }

    res.json(company);
  } catch (err) {
    console.error('Erro ao buscar empresa:', err);
    res.status(500).json({ error: "Erro ao buscar empresa" });
  }
});

// Atualizar empresa
app.put("/companies/:id", authenticate, async (req, res) => {
  const { id } = req.params;
  const { name, areaAtuacao, city, phone, whatsapp, description, website } = req.body;

  try {
    const company = await prisma.company.findUnique({
      where: { id: parseInt(id) }
    });

    if (!company) {
      return res.status(404).json({ error: "Empresa não encontrada" });
    }

    if (company.userId !== req.userId) {
      return res.status(403).json({ error: "Sem permissão para editar esta empresa" });
    }

    const updatedCompany = await prisma.company.update({
      where: { id: parseInt(id) },
      data: {
        name,
        areaAtuacao,
        city,
        phone,
        whatsapp,
        description,
        website,
      },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            email: true,
          }
        }
      }
    });

    res.json(updatedCompany);
  } catch (err) {
    console.error('Erro ao atualizar empresa:', err);
    res.status(500).json({ error: "Erro ao atualizar empresa" });
  }
});

// --------------------- SERVER ---------------------
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Servidor rodando na porta ${PORT}`);
});

