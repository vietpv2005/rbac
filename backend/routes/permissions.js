const express = require("express");

const Permission = require("../models/Permission");

const {
    authenticate,
    requirePermission
} = require("../middleware/auth");

const {
    fail
} = require("../utils/http");

const router = express.Router();
router.use(authenticate);
router.get(
    "/",
    requirePermission("permissions:read"),
    async (req, res) => {
        const { resource } = req.query;

        const filter = {};

        // Lọc theo resource nếu có truyền lên
        if (resource) {
            filter.resource = String(resource);
        }

        // Lấy danh sách quyền và sắp xếp
        const permissions = await Permission.find(filter)
            .sort({
                resource: 1,
                code: 1
            });

        // Trả về kết quả
        return res.json({
            data: permissions.map(permission => ({
                code: permission.code,
                resource: permission.resource,
                action: permission.action,
                description: permission.description
            })),
            meta: {
                totalItems: permissions.length
            }
        });
    }
);



module.exports = router;