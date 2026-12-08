
const express = require("express");
const bcrypt = require("bcryptjs");

const User = require("../models/User");
const Role = require("../models/Role");

const {
    authenticate,
    requirePermission
} = require("../middleware/auth");

const {
    missingPermissions,
    isLastSuperAdmin
} = require("../utils/rbac");

const {
    fail,
    detail,
    notAllowedFields,
    isObjectId,
    parsePaging,
    parseSort,
    escapeRegex,
    pageMeta,
    userView,
    roleSummary
} = require("../utils/http");

const router = express.Router();

// Tất cả API trong routes/users.js đều cần đăng nhập
router.use(authenticate);

// Middleware lấy thông tin user theo userId
async function loadUser(req, res, next) {
    const { userId } = req.params;

    const user = isObjectId(userId)
        ? await User.findOne({
            _id: userId,
            status: { $ne: "deleted" }
        }).populate("roles")
        : null;

    if (!user) {
        return fail(
            res,
            404,
            "USER_NOT_FOUND",
            "Không tìm thấy người dùng."
        );
    }

    req.target = user;
    next();
}

// TODO: Viết loadRole tương tự ở phần sau
async function loadRole(req, res, next) {
    if (!isObjectId(req.params.roleId)) {
        return fail(
            res,
            400,
            "INVALID_ID",
            "roleId không hợp lệ."
        );
    }

    const role = await Role.findById(req.params.roleId);

    if (!role) {
        return fail(
            res,
            404,
            "ROLE_NOT_FOUND",
            "Không tìm thấy role."
        );
    }

    req.targetRole = role;
    next();
}

// GET /users
router.get("/", requirePermission("users:read"), async (req, res) => {
    // Sẽ triển khai ở mục 2.3
    const q = req.query;
    const details =[];

    const {page, limit} = parsePaging(q, details);

    const sort = parseSort(
        q.sort || "-createdAt",
        ["fullName", "email", "createdAt", "lastLoginAt"],
        details
    );

    if (q.status && !["active", "locked"].includes(q.status)){
        details.push(
            detail(
                "status",
                "INVALID_VALUE",
                "status phải là active hoặc locked."
            )
        );
    }

    if (q.roleId && !isObjectId(q.roleId)) {
        details.push(
            detail(
                "roleId",
                "INVALID_VALUE",
                "roleId phải là ObjectId hợp lệ."
            )
        );
    }

    if (q.q && String(q.q).trim().length < 2) {
        details.push(
            detail(
                "q",
                "INVALID_VALUE",
                "Từ khóa tìm kiếm phải có ít nhất 2 ký tự."
            )
        );
    }

    if (details.length) {
        return fail(
            res,
            400,
            "INVALID_QUERY_PARAMETER",
            "Tham số truy vấn không hợp lệ.",
            details
        );
    }

    const filter = {
        status: q.status || { $ne: "deleted" }
    };

    if (q.roleId) {
        filter.roles = q.roleId;
    }

    if (q.q) {
        const re = {
            $regex: escapeRegex(String(q.q).trim()),
            $options: "i"
        };

        filter.$or = [
            { fullName: re },
            { email: re }
        ];
    }

    const [items, totalItems] = await Promise.all([
        User.find(filter)
            .sort({ ...sort, _id: 1 })
            .skip((page - 1) * limit)
            .limit(limit)
            .populate("roles"),

        User.countDocuments(filter)
    ]);

    res.json({
        data: items.map(userView),
        meta: pageMeta(page, limit, totalItems)
    });
});

const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/; 
// POST /users
router.post("/", requirePermission("users:create"), async (req, res) => {
    // Sẽ triển khai ở mục 2.4
    const body = req.body || {};
    const details = notAllowedFields(body, ["email", "fullName", "phone", 
"password", "roleIds"]); 
    if (!body.password) {
        details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."))} 
    else if (!PASSWORD_RE.test(body.password)) {
        details.push(detail("password", 
    "WEAK_PASSWORD", "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."))}

    if (body.roleIds != undefined && (!Array.isArray(body.roleIds) || !body.roleIds.every(id => isObjectId(id)))){
        details.push(
            detail(
                "roleIds",
                "INVALID_VALUE",
                "roleIds phải là mảng ObjectId hợp lệ."
            )
        );
    }

    if(details.length){
        return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
    }

    let roles = [];
    const roleIds = [...new Set(body.roleIds || [])];
    if (roleIds.length){
        if (!req.permissions.has("roles:assign")) {
            return fail(res, 403, "FORBIDDEN", 
"Gán role khi tạo người dùng cần quyền roles:assign."); 
        }
        roles = await Role.find({ _id: { $in: roleIds } }); 
        if (roles.length !== roleIds.length){
             return fail(res, 400, "ROLE_NOT_FOUND", 
"Có role không tồn tại trong roleIds."); 
        }

        const missing = missingPermissions(
            roles.flatMap(role => role.permissions),
            req.permissions
        );

        if (missing.length) {
            return fail(
                res,
                403,
                "PRIVILEGE_ESCALATION",
                `Bạn không có quyền để gán các quyền: ${missing.join(", ")}.`
            );
        }

    } else {

        // Không truyền roleIds thì mặc định là member
        roles = await Role.find({
            code: "member"
        });

        if (!roles.length) {
            return fail(
                res,
                500,
                "INTERNAL_ERROR",
                "Không tìm thấy role member trong hệ thống."
            );
        }
    }

    const email = String(body.email || "").trim().toLowerCase();
    if (
        email &&
        await User.exists({ email })
    ) {
        return fail(
            res,
            409,
            "EMAIL_ALREADY_EXISTS",
            "Email đã được sử dụng."
        );
    }

    const user = await User.create({
        email: body.email,
        fullName: body.fullName,
        phone: body.phone ?? null,
        passwordHash: await bcrypt.hash(body.password, 10),
        roles: roles.map(role => role._id)
    });

    await user.populate("roles");

    res.status(201)
        .location(`${req.baseUrl}/${user._id}`)
        .json(userView(user));

});

// GET /users/:userId
router.get(
    "/:userId",
    requirePermission("users:read"),
    loadUser,
    (req, res) => res.json(userView(req.target))
);

// PATCH /users/:userId
router.patch(
    "/:userId",
    requirePermission("users:update"),
    loadUser,
    async (req, res) => {
        // Sẽ triển khai ở mục 2.5
        const bo = req.body || {};
        const user = req.target;

        const details = notAllowedFields(bo, ["fullName", "status", "email", "phone"]);

        if (bo.status !== undefined && !["active", "locked"].includes(bo.status)){
            details.push(
                detail(
                    "status",
                    "INVALID_VALUE",
                    "status chỉ được nhận active hoặc locked."
                )
            )
        }

         if (details.length) {
            return fail(
                res,
                400,
                "VALIDATION_ERROR",
                "Dữ liệu đầu vào không hợp lệ.",
                details
            );
        }

        if (
            bo.status === "locked" &&
            String(user._id) === String(req.user._id)
        ) {
            return fail(
                res,
                403,
                "SELF_ACTION_FORBIDDEN",
                "Bạn không thể tự khóa tài khoản của mình."
            );
        }

        if (
            bo.status === "locked" &&
            user.status !== "locked" &&
            await isLastSuperAdmin(user)
        ) {
            return fail(
                res,
                409,
                "LAST_SUPER_ADMIN",
                "Không thể khóa super-admin cuối cùng."
            );
        }

        if (bo.email !== undefined) {
            const email = String(body.email).trim().toLowerCase();

            const existingUser = await User.findOne({
                email,
                _id: { $ne: user._id }
            });

            if (existingUser) {
                return fail(
                    res,
                    409,
                    "EMAIL_ALREADY_EXISTS",
                    "Email đã được sử dụng."
                );
            }

            user.email = email;
        }

        for (const key of ["fullName", "phone", "status"]) {
            if (key in bo) {
                user[key] = bo[key];
            }
        }

        await user.save();

        res.json(userView(user));
    }
);

// DELETE /users/:userId
router.delete(
    "/:userId",
    requirePermission("users:delete"),
    loadUser,
    async (req, res) => {
        // Sẽ triển khai ở mục 2.6
        const user = req.target;
        if (String(user._id) === String(req.user._id)){
            return fail(
                res,
                403,
                "SELF_ACTION_FORBIDDEN",
                "Bạn không thể tự xóa tài khoản của mình."
            );
        }

        if (await isLastSuperAdmin(user)) {
            return fail(
                res,
                409,
                "LAST_SUPER_ADMIN",
                "Không thể xóa super-admin cuối cùng."
            );
        }

        user.status = "deleted";
        await user.save();

        res.status(204).end();

    }
);

// GET /users/:userId/roles
router.get(
    "/:userId/roles",
    requirePermission("users:read"),
    loadUser,
    (req, res) => {
        // Sẽ triển khai sau
    }
);

// Gán role
router.put(
    "/:userId/roles/:roleId",
    requirePermission("roles:assign"),
    loadUser,
    async (req, res) => {
        const user = req.target;
        const { roleId } = req.params;

        // 1. Kiểm tra roleId hợp lệ và tồn tại -> 404 ROLE_NOT_FOUND
        if (!isObjectId(roleId)) {
            return fail(
                res,
                404,
                "ROLE_NOT_FOUND",
                "Vai trò không tồn tại."
            );
        }

        const role = await Role.findById(roleId);
        if (!role) {
            return fail(
                res,
                404,
                "ROLE_NOT_FOUND",
                "Vai trò không tồn tại."
            );
        }

        // 2. Kiểm tra leo thang đặc quyền -> 403 PRIVILEGE_ESCALATION
        const missing = missingPermissions(
            role.permissions,
            req.permissions
        );

        if (missing.length) {
            return fail(
                res,
                403,
                "PRIVILEGE_ESCALATION",
                "Bạn không thể gán role chứa quyền vượt quá quyền của mình."
            );
        }

        // 3. Gán vai trò (Idempotent: chỉ thêm nếu user chưa có role này)
        await User.updateOne(
            { _id: user._id },
            { $addToSet: { roles: role._id } }
        );

        // 4. Trả về 204 No Content
        return res.status(204).send();

    }
);

// Gỡ role
router.delete(
    "/:userId/roles/:roleId",
    requirePermission("roles:assign"),
    loadUser,
    async (req, res) => {
        const user = req.target;
        const { roleId } = req.params;

        // 1. Kiểm tra roleId hợp lệ và tồn tại -> 404 ROLE_NOT_FOUND
        if (!isObjectId(roleId)) {
            return fail(
                res,
                404,
                "ROLE_NOT_FOUND",
                "Vai trò không tồn tại."
            );
        }

        const role = await Role.findById(roleId);
        if (!role) {
            return fail(
                res,
                404,
                "ROLE_NOT_FOUND",
                "Vai trò không tồn tại."
            );
        }

        // 2. Không cho phép tự gỡ role của chính mình -> 403 SELF_ACTION_FORBIDDEN
        // (Sửa req.user?._id thành req.userId nếu middleware auth của bạn lưu tên khác)
        const currentUserId = req.user?._id || req.userId;
        if (currentUserId && String(user._id) === String(currentUserId)) {
            return fail(
                res,
                403,
                "SELF_ACTION_FORBIDDEN",
                "Không thể tự gỡ vai trò của chính mình."
            );
        }

        // 3. Không cho phép gỡ role có quyền vượt quá quyền của mình -> 403 PRIVILEGE_ESCALATION
        const missing = missingPermissions(
            role.permissions,
            req.permissions
        );

        if (missing.length) {
            return fail(
                res,
                403,
                "PRIVILEGE_ESCALATION",
                "Bạn không thể gỡ role chứa quyền vượt quá quyền của mình."
            );
        }

        // 4. Không thể gỡ role super-admin cuối cùng -> 409 LAST_SUPER_ADMIN
        if (
            role.code === "super-admin" &&
            await isLastSuperAdmin(user)
        ) {
            return fail(
                res,
                409,
                "LAST_SUPER_ADMIN",
                "Không thể gỡ role super-admin cuối cùng."
            );
        }

        // 5. Gỡ vai trò bằng $pull (Idempotent: kể cả user chưa có role đó cũng không báo lỗi)
        await User.updateOne(
            { _id: user._id },
            { $pull: { roles: role._id } }
        );

        // 6. Trả về 204 No Content (không có body)
        return res.status(204).send();
    }
);

module.exports = router;
