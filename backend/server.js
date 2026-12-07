
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");

const { fail, detail } = require("./utils/http");

// Import các route
const authRoutes = require("./routes/auth");
const userRoutes = require("./routes/users");
const roleRoutes = require("./routes/roles");
const permissionRoutes = require("./routes/permissions");

const app = express();

// 1. Cấu hình CORS
const allowed = (process.env.CORS_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

app.use(cors({
    origin: (origin, cb) => {
        cb(null, !origin || allowed.includes(origin));
    },
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    allowedHeaders: ["Authorization", "Content-Type"],
    exposedHeaders: ["Location"],
}));

// 2. Cho phép đọc JSON
app.use(express.json({ limit: "100kb" }));

// 3. Kiểm tra các route đã import
const routes = [
    ["auth", authRoutes],
    ["users", userRoutes],
    ["roles", roleRoutes],
    ["permissions", permissionRoutes],
];

for (const [name, router] of routes) {
    if (typeof router !== "function") {
        console.error(
            `LỖI: routes/${name} không export một Express Router hợp lệ.`
        );
        console.error("Kiểu dữ liệu nhận được:", typeof router);
        process.exit(1);
    }
}

// 4. Đăng ký routes
app.use("/api/v1", authRoutes);
app.use("/api/v1/users", userRoutes);
app.use("/api/v1/roles", roleRoutes);
app.use("/api/v1/permissions", permissionRoutes);

// 5. Error handler
app.use((err, req, res, next) => {

    // JSON không hợp lệ
    if (err.type === "entity.parse.failed") {
        return fail(
            res,
            400,
            "MALFORMED_JSON",
            "Body không phải JSON hợp lệ."
        );
    }

    // Lỗi validation của Mongoose
    if (err.name === "ValidationError") {
        const details = Object.values(err.errors).map((e) =>
            detail(
                e.path,
                e.kind === "required" ? "REQUIRED" : "INVALID_VALUE",
                e.message
            )
        );

        return fail(
            res,
            400,
            "VALIDATION_ERROR",
            "Dữ liệu đầu vào không hợp lệ.",
            details
        );
    }

    // Lỗi duplicate key
    if (err.code === 11000) {
        const field = Object.keys(err.keyPattern || {})[0];

        if (field === "email") {
            return fail(
                res,
                409,
                "EMAIL_ALREADY_EXISTS",
                "Email đã được sử dụng."
            );
        }

        if (field === "code") {
            return fail(
                res,
                409,
                "ROLE_CODE_EXISTS",
                "Mã role đã được sử dụng."
            );
        }

        return fail(
            res,
            409,
            "CONFLICT",
            "Dữ liệu bị trùng."
        );
    }

    // Lỗi không xác định
    console.error(err);

    return fail(
        res,
        500,
        "INTERNAL_ERROR",
        "Đã có lỗi phía server. Vui lòng thử lại sau."
    );
});

// 6. Endpoint không tồn tại
app.use((req, res) => {
    return fail(
        res,
        404,
        "ENDPOINT_NOT_FOUND",
        `Không có endpoint ${req.method} ${req.path}.`
    );
});

// 7. Kết nối MongoDB và khởi động server
async function startServer() {
    try {
        await mongoose.connect(process.env.MONGODB_URI);

        console.log("Connected to MongoDB");

        const PORT = Number(process.env.PORT || 3001);

        app.listen(PORT, () => {
            console.log(`Server running at http://localhost:${PORT}`);
        });

    } catch (err) {
        console.error("MongoDB Error:", err.message);
        process.exit(1);
    }
}

startServer();
