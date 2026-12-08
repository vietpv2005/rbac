const express = require("express");

const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");

const {
    authenticate,
    requirePermission
} = require("../middleware/auth");

const {
    fail,
    detail,
    notAllowedFields,
    isObjectId,
    parsePaging,
    parseSort,
    escapeRegex,
    pageMeta,
    roleSummary
} = require("../utils/http");

const {
    missingPermissions
} = require("../utils/rbac");

const router = express.Router();

const countUsers = (roleId) => {
    return User.countDocuments({
        roles: roleId,
        status: { $ne: "deleted" }
    });
};


async function checkPermissionList(perms) {

    // Kiểm tra permissions có phải mảng các chuỗi không
    if (
        !Array.isArray(perms) ||
        !perms.every((p) => typeof p === "string")
    ) {
        return {
            status: 400,
            code: "VALIDATION_ERROR",
            details: [
                detail(
                    "permissions",
                    "INVALID_TYPE",
                    "permissions phải là mảng mã quyền."
                )
            ]
        };
    }

    // Lấy các mã quyền tồn tại trong MongoDB
    const known = new Set(
        (
            await Permission.find({
                code: { $in: perms }
            })
        ).map((p) => p.code)
    );

    // Tìm những mã quyền không tồn tại
    const unknown = perms.filter((p) => !known.has(p));

    // Nếu có quyền không tồn tại
    if (unknown.length) {
        return {
            status: 400,
            code: "PERMISSION_NOT_FOUND",
            details: unknown.map((p) =>
                detail(
                    "permissions",
                    "NOT_FOUND",
                    `Quyền '${p}' không tồn tại.`
                )
            )
        };
    }

    // Tất cả quyền đều hợp lệ
    return null;
}


router.use(authenticate);


router.get(
    "/",
    requirePermission("roles:read"),
    async (req, res) => {
        const details = [];

        // 1. Lấy thông tin phân trang (truyền mảng details)
        const paging = parsePaging(req.query, details);

        // 2. Lấy thông tin sắp xếp (chỉ gọi parseSort khi client có truyền ?sort=...)
        const sorting = req.query.sort !== undefined
            ? parseSort(req.query.sort, ["name", "code", "createdAt"], details)
            : { name: 1 };

        // Nếu client không truyền hoặc truyền ?sort= rỗng thì mặc định sort theo name tăng dần
        if (Object.keys(sorting).length === 0) {
            sorting.name = 1;
        }

        // Nếu page, limit hoặc sort không hợp lệ thì trả về 400
        if (details.length) {
            return fail(
                res,
                400,
                "VALIDATION_ERROR",
                "Tham số truy vấn không hợp lệ.",
                details
            );
        }

        // 3. Lấy từ khóa tìm kiếm
        const q = String(req.query.q || "").trim();

        // 4. Tạo điều kiện truy vấn
        const filter = {};

        if (q) {
            const regex = new RegExp(escapeRegex(q), "i");

            filter.$or = [
                { name: regex },
                { code: regex }
            ];
        }

        // 5. Tính skip và lấy danh sách role + tổng số role
        const skip = (paging.page - 1) * paging.limit;

        const [roles, totalItems] = await Promise.all([
            Role.find(filter)
                .sort({
                    ...sorting,
                    _id: 1
                })
                .skip(skip)
                .limit(paging.limit),

            Role.countDocuments(filter)
        ]);

        // 6. Đếm số user thuộc từng role
        const userCounts = await Promise.all(
            roles.map((role) => countUsers(role._id))
        );

        // 7. Gắn userCount vào từng role
        const data = roles.map((role, index) => ({
            ...roleSummary(role),
            userCount: userCounts[index]
        }));

        // 8. Trả kết quả
        return res.json({
            data,
            meta: pageMeta(
                paging.page,
                paging.limit,
                totalItems
            )
        });
    }
);


router.post(
    "/",
    requirePermission("roles:create"),
    async (req, res) => {

        const body = req.body || {};

        // 1. Kiểm tra các trường không được phép gửi lên
        const details = notAllowedFields(
            body,
            ["code", "name", "description", "permissions"]
        );

        // 2. Kiểm tra code
        if (
            typeof body.code !== "string" ||
            !body.code.trim()
        ) {
            details.push(
                detail(
                    "code",
                    "REQUIRED",
                    "Mã role không được để trống."
                )
            );
        }

        // 3. Kiểm tra name
        if (
            typeof body.name !== "string" ||
            !body.name.trim()
        ) {
            details.push(
                detail(
                    "name",
                    "REQUIRED",
                    "Tên role không được để trống."
                )
            );
        }

        // 4. Kiểm tra description
        if (
            body.description !== undefined &&
            typeof body.description !== "string"
        ) {
            details.push(
                detail(
                    "description",
                    "INVALID_TYPE",
                    "description phải là chuỗi."
                )
            );
        }

        // 5. Nếu có lỗi đầu vào thì trả về 400
        if (details.length) {
            return fail(
                res,
                400,
                "VALIDATION_ERROR",
                "Dữ liệu đầu vào không hợp lệ.",
                details
            );
        }

        // 6. Chuẩn hóa dữ liệu
        const code = body.code.trim();
        const name = body.name.trim();
        const description = body.description?.trim() || "";
        const permissions = body.permissions ?? [];

        // 7. Kiểm tra danh sách mã quyền
        const permissionError = await checkPermissionList(
            permissions
        );

        if (permissionError) {
            return fail(
                res,
                permissionError.status,
                permissionError.code,
                "Danh sách quyền không hợp lệ.",
                permissionError.details
            );
        }

        // 8. Kiểm tra chống leo thang đặc quyền
        const missing = missingPermissions(
            permissions,
            req.permissions
        );

        if (missing.length) {
            return fail(
                res,
                403,
                "PRIVILEGE_ESCALATION",
                `Bạn không có quyền cấp các quyền: ${missing.join(", ")}.`
            );
        }

        // 9. Kiểm tra code đã tồn tại chưa
        const existingRole = await Role.findOne({ code });

        if (existingRole) {
            return fail(
                res,
                409,
                "ROLE_CODE_EXISTS",
                "Mã role đã được sử dụng."
            );
        }

        // 10. Tạo role mới
        const role = await Role.create({
            code,
            name,
            description,
            permissions
        });

        // 11. Trả kết quả
        return res
            .status(201)
            .location(`${req.baseUrl}/${role._id}`)
            .json(roleSummary(role));
    }
);


router.patch(
    "/:roleId",
    requirePermission("roles:update"),
    async (req, res) => {

        // 1. Lấy roleId từ URL
        const { roleId } = req.params;

        // 2. Kiểm tra roleId có đúng định dạng ObjectId không
        if (!isObjectId(roleId)) {
            return fail(
                res,
                400,
                "INVALID_ID",
                "roleId không hợp lệ."
            );
        }

        // 3. Tìm role trong MongoDB
        const role = await Role.findById(roleId);

        if (!role) {
            return fail(
                res,
                404,
                "ROLE_NOT_FOUND",
                "Không tìm thấy role."
            );
        }

        // 4. Lấy dữ liệu gửi lên
        const body = req.body || {};

        // 5. Chỉ cho phép sửa name và description
        const details = notAllowedFields(
            body,
            ["name", "description"]
        );

        // 6. Kiểm tra name nếu client gửi lên
        if (
            body.name !== undefined &&
            (
                typeof body.name !== "string" ||
                !body.name.trim()
            )
        ) {
            details.push(
                detail(
                    "name",
                    "INVALID_VALUE",
                    "name phải là chuỗi không được để trống."
                )
            );
        }

        // 7. Kiểm tra description nếu client gửi lên
        if (
            body.description !== undefined &&
            typeof body.description !== "string"
        ) {
            details.push(
                detail(
                    "description",
                    "INVALID_TYPE",
                    "description phải là chuỗi."
                )
            );
        }

        // 8. Nếu có lỗi thì trả về 400
        if (details.length) {
            return fail(
                res,
                400,
                "VALIDATION_ERROR",
                "Dữ liệu đầu vào không hợp lệ.",
                details
            );
        }

        // 9. Chỉ cập nhật những trường được gửi lên
        if (body.name !== undefined) {
            role.name = body.name.trim();
        }

        if (body.description !== undefined) {
            role.description = body.description.trim();
        }

        // 10. Lưu thay đổi
        await role.save();

        // 11. Trả thông tin role sau khi cập nhật
        return res.json(roleSummary(role));
    }
);


router.delete(
    "/:roleId",
    requirePermission("roles:delete"),
    async (req, res) => {

        // 1. Lấy roleId từ URL
        const { roleId } = req.params;

        // 2. Kiểm tra định dạng ObjectId
        if (!isObjectId(roleId)) {
            return fail(
                res,
                400,
                "INVALID_ID",
                "roleId không hợp lệ."
            );
        }

        // 3. Tìm role trong MongoDB
        const role = await Role.findById(roleId);

        if (!role) {
            return fail(
                res,
                404,
                "ROLE_NOT_FOUND",
                "Không tìm thấy role."
            );
        }

        // 4. Không cho phép xóa system role
        if (role.isSystem) {
            return fail(
                res,
                409,
                "SYSTEM_ROLE_PROTECTED",
                "Không thể xóa role hệ thống."
            );
        }

        // 5. Kiểm tra role có đang được user sử dụng không
        const userCount = await countUsers(role._id);

        if (userCount > 0) {
            return fail(
                res,
                409,
                "ROLE_IN_USE",
                "Không thể xóa role đang được sử dụng."
            );
        }

        // 6. Xóa role khỏi MongoDB
        await Role.deleteOne({ _id: role._id });

        // 7. Trả HTTP 204
        return res.status(204).end();
    }
);


router.put(
    "/:roleId/permissions",
    requirePermission("roles:update"),
    async (req, res) => {

        // 1. Lấy roleId từ URL
        const { roleId } = req.params;

        // 2. Kiểm tra ObjectId
        if (!isObjectId(roleId)) {
            return fail(
                res,
                400,
                "INVALID_ID",
                "roleId không hợp lệ."
            );
        }

        // 3. Tìm role
        const role = await Role.findById(roleId);

        if (!role) {
            return fail(
                res,
                404,
                "ROLE_NOT_FOUND",
                "Không tìm thấy role."
            );
        }

        // 4. Không cho phép thay đổi permissions của system role
        if (role.isSystem) {
            return fail(
                res,
                409,
                "SYSTEM_ROLE_PROTECTED",
                "Không thể thay đổi permissions của role hệ thống."
            );
        }

        // 5. Kiểm tra body
        const body = req.body || {};

        const details = notAllowedFields(
            body,
            ["permissions"]
        );

        if (details.length) {
            return fail(
                res,
                400,
                "VALIDATION_ERROR",
                "Dữ liệu đầu vào không hợp lệ.",
                details
            );
        }

        // 6. Kiểm tra danh sách permissions
        const permissions = body.permissions;

        const permissionError = await checkPermissionList(
            permissions
        );

        if (permissionError) {
            return fail(
                res,
                permissionError.status,
                permissionError.code,
                "Danh sách quyền không hợp lệ.",
                permissionError.details
            );
        }

        // 7. Tìm những quyền bị thêm hoặc bị loại bỏ
        const oldPermissions = role.permissions;

        const changedPermissions = [
            ...oldPermissions.filter(
                permission => !permissions.includes(permission)
            ),
            ...permissions.filter(
                permission => !oldPermissions.includes(permission)
            )
        ];

        // 8. Kiểm tra chống leo thang đặc quyền
        const missing = missingPermissions(
            changedPermissions,
            req.permissions
        );

        if (missing.length) {
            return fail(
                res,
                403,
                "PRIVILEGE_ESCALATION",
                `Bạn không có quyền thay đổi các quyền: ${missing.join(", ")}.`
            );
        }

        // 9. Thay thế toàn bộ danh sách permissions
        role.permissions = [...new Set(permissions)];

        // 10. Lưu vào MongoDB
        await role.save();

        // 11. Trả role sau khi cập nhật
        return res.json(roleSummary(role));
    }
);


router.get(
    "/:roleId/permissions",
    requirePermission("roles:read"),
    async (req, res) => {

        // 1. Lấy roleId từ URL
        const { roleId } = req.params;

        // 2. Kiểm tra ObjectId
        if (!isObjectId(roleId)) {
            return fail(
                res,
                400,
                "INVALID_ID",
                "roleId không hợp lệ."
            );
        }

        // 3. Tìm role
        const role = await Role.findById(roleId);

        if (!role) {
            return fail(
                res,
                404,
                "ROLE_NOT_FOUND",
                "Không tìm thấy role."
            );
        }

        // 4. Lấy danh sách permission của role
        const permissions = await Permission.find({
            code: { $in: role.permissions }
        }).sort({
            resource: 1,
            code: 1
        });

        // 5. Trả kết quả
        const data = permissions.map(permission => ({
            code: permission.code,
            resource: permission.resource,
            action: permission.action,
            description: permission.description
        }));

        return res.json({
            data,
            meta: {
                totalItems: data.length
            }
        });
    }
);


router.get(
    "/:roleId",
    requirePermission("roles:read"),
    async (req, res) => {

        // 1. Lấy roleId từ URL
        const { roleId } = req.params;

        // 2. Kiểm tra định dạng ObjectId
        if (!isObjectId(roleId)) {
            return fail(
                res,
                400,
                "INVALID_ID",
                "roleId không hợp lệ."
            );
        }

        // 3. Tìm role trong MongoDB
        const role = await Role.findById(roleId);

        if (!role) {
            return fail(
                res,
                404,
                "ROLE_NOT_FOUND",
                "Không tìm thấy role."
            );
        }

        // 4. Đếm số user đang sử dụng role
        const userCount = await countUsers(role._id);

        // 5. Trả thông tin role
        return res.json({
            ...roleSummary(role),
            userCount
        });
    }
);


module.exports = router;