
const Role = require("../models/Role");
const User = require("../models/User");

// Tìm những quyền mà người gọi KHÔNG có
const missingPermissions = (codes, myPermissions) => {
    return [...new Set(codes)].filter(
        code => !myPermissions.has(code)
    );
};

// Kiểm tra user có phải super-admin active cuối cùng không
async function isLastSuperAdmin(user) {

    // Tìm role super-admin
    const sa = await Role.findOne({
        code: "super-admin"
    });

    // User không có role super-admin thì không phải
    if (
        !sa ||
        !user.roles.some(
            r => String(r._id || r) === String(sa._id)
        )
    ) {
        return false;
    }

    // Đếm số super-admin active khác user hiện tại
    const others = await User.countDocuments({
        _id: { $ne: user._id },
        status: "active",
        roles: sa._id
    });

    // Không còn super-admin active nào khác
    return others === 0;
}

module.exports = {
    missingPermissions,
    isLastSuperAdmin
};
