
const pool = require('../config/database');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

// ================================
// Helpers
// ================================

const validatePassword = (password) => {
    return typeof password === 'string' && password.length >= 8;
};

const validatePhone = (phone) => {
    return typeof phone === 'string' &&
        /^[0-9+]{8,20}$/.test(phone);
};

const validateCoordinates = (lat, lng) => {
    return Number.isFinite(Number(lat)) &&
        Number.isFinite(Number(lng)) &&
        Number(lat) >= -90 &&
        Number(lat) <= 90 &&
        Number(lng) >= -180 &&
        Number(lng) <= 180;
};

const createToken = (user) => {
    if (!process.env.JWT_SECRET) {
        throw new Error('JWT_SECRET is not configured');
    }

    return jwt.sign(
        {
            id: user.id,
            role: user.role
        },
        process.env.JWT_SECRET,
        { expiresIn: '30d' }
    );
};

// ================================
// Register
// ================================

const register = async (req, res) => {
    const client = await pool.connect();

    try {
        const {
            name,
            phone,
            password,
            role,
            service_id,
            lat,
            lng
        } = req.body;

        if (!name || typeof name !== 'string' || name.trim().length < 2) {
            return res.status(400).json({
                error: 'الاسم غير صالح'
            });
        }

        if (!validatePhone(phone)) {
            return res.status(400).json({
                error: 'رقم الهاتف غير صالح'
            });
        }

        if (!validatePassword(password)) {
            return res.status(400).json({
                error: 'كلمة المرور يجب أن تحتوي على 8 أحرف على الأقل'
            });
        }

        if (!['user', 'craftsman'].includes(role)) {
            return res.status(400).json({
                error: 'نوع الحساب غير صالح'
            });
        }

        if (role === 'craftsman' && !validateCoordinates(lat, lng)) {
            return res.status(400).json({
                error: 'يجب إدخال موقع صحيح للحرفي'
            });
        }

        if (
            service_id !== undefined &&
            (!Number.isInteger(Number(service_id)) || Number(service_id) <= 0)
        ) {
            return res.status(400).json({
                error: 'نوع الخدمة غير صالح'
            });
        }

        await client.query('BEGIN');

        const existingUser = await client.query(
            'SELECT id FROM users WHERE phone = $1',
            [phone]
        );

        if (existingUser.rows.length > 0) {
            await client.query('ROLLBACK');

            return res.status(409).json({
                error: 'رقم الهاتف مسجل مسبقاً'
            });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const newUser = await client.query(
            `INSERT INTO users (name, phone, password, role)
             VALUES ($1, $2, $3, $4)
             RETURNING id, name, phone, role, created_at`,
            [name.trim(), phone, hashedPassword, role]
        );

        const user = newUser.rows[0];

        if (role === 'craftsman') {
            const craftsmanResult = await client.query(
                `INSERT INTO craftsmen
                 (user_id, lat, lng, is_verified, is_active, score, badge)
                 VALUES ($1, $2, $3, false, true, 0, $4)
                 RETURNING id`,
                [user.id, Number(lat), Number(lng), 'عادي']
            );

            if (service_id) {
                await client.query(
                    `INSERT INTO craftsman_services
                     (craftsman_id, service_id)
                     VALUES ($1, $2)`,
                    [craftsmanResult.rows[0].id, Number(service_id)]
                );
            }
        }

        await client.query('COMMIT');

        const token = createToken(user);

        return res.status(201).json({
            message: 'User created successfully',
            user,
            token
        });

    } catch (error) {
        await client.query('ROLLBACK');

        if (error.code === '23505') {
            return res.status(409).json({
                error: 'رقم الهاتف مسجل مسبقاً'
            });
        }

        if (error.code === '23503') {
            return res.status(400).json({
                error: 'الخدمة المحددة غير موجودة'
            });
        }

        console.error('Register error:', error.message);

        return res.status(500).json({
            error: 'Server error'
        });

    } finally {
        client.release();
    }
};

// ================================
// Login
// ================================

const login = async (req, res) => {
    try {
        const { phone, password } = req.body;

        if (!validatePhone(phone) || typeof password !== 'string') {
            return res.status(400).json({
                error: 'بيانات الدخول غير صالحة'
            });
        }

        const result = await pool.query(
            `SELECT id, name, phone, password, role
             FROM users
             WHERE phone = $1`,
            [phone]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                error: 'رقم الهاتف أو كلمة المرور غير صحيحة'
            });
        }

        const user = result.rows[0];

        const validPassword = await bcrypt.compare(
            password,
            user.password
        );

        if (!validPassword) {
            return res.status(401).json({
                error: 'رقم الهاتف أو كلمة المرور غير صحيحة'
            });
        }

        const token = createToken(user);

        return res.json({
            message: 'Login successful',
            user: {
                id: user.id,
                name: user.name,
                phone: user.phone,
                role: user.role
            },
            token
        });

    } catch (error) {
        console.error('Login error:', error.message);

        return res.status(500).json({
            error: 'Server error'
        });
    }
};

// ================================
// Get Profile
// ================================

const getProfile = async (req, res) => {
    try {
        const userId = req.user.id;

        const result = await pool.query(
            `SELECT id, name, phone, role, created_at,
                    customer_score, customer_badge,
                    customer_rating, total_customer_ratings
             FROM users
             WHERE id = $1`,
            [userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: 'User not found'
            });
        }

        const profile = result.rows[0];

        if (profile.role === 'craftsman') {
            const craftsman = await pool.query(
                `SELECT c.*,
                    (
                        SELECT COALESCE(
                            json_agg(
                                json_build_object(
                                    'id', s.id,
                                    'name', s.name
                                )
                            ),
                            '[]'::json
                        )
                        FROM craftsman_services cs
                        JOIN services s ON s.id = cs.service_id
                        WHERE cs.craftsman_id = c.id
                    ) AS services
                 FROM craftsmen c
                 WHERE c.user_id = $1`,
                [userId]
            );

            if (craftsman.rows.length > 0) {
                profile.craftsman = craftsman.rows[0];
            }
        }

        return res.json(profile);

    } catch (error) {
        console.error('Get profile error:', error.message);

        return res.status(500).json({
            error: 'Server error'
        });
    }
};

// ================================
// Update Profile
// ================================

const updateProfile = async (req, res) => {
    try {
        const userId = req.user.id;
        const { name, phone } = req.body;

        if (name !== undefined &&
            (typeof name !== 'string' || name.trim().length < 2)) {
            return res.status(400).json({
                error: 'الاسم غير صالح'
            });
        }

        if (phone !== undefined && !validatePhone(phone)) {
            return res.status(400).json({
                error: 'رقم الهاتف غير صالح'
            });
        }

        const updates = [];
        const values = [];

        if (name !== undefined) {
            values.push(name.trim());
            updates.push(`name = $${values.length}`);
        }

        if (phone !== undefined) {
            values.push(phone);
            updates.push(`phone = $${values.length}`);
        }

        if (updates.length === 0) {
            return res.status(400).json({
                error: 'لا توجد بيانات للتحديث'
            });
        }

        values.push(userId);

        const result = await pool.query(
            `UPDATE users
             SET ${updates.join(', ')}
             WHERE id = $${values.length}
             RETURNING id, name, phone, role`,
            values
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: 'User not found'
            });
        }

        return res.json({
            message: 'Profile updated successfully',
            user: result.rows[0]
        });

    } catch (error) {
        if (error.code === '23505') {
            return res.status(409).json({
                error: 'رقم الهاتف مستخدم من حساب آخر'
            });
        }

        console.error('Update profile error:', error.message);

        return res.status(500).json({
            error: 'Server error'
        });
    }
};

// ================================
// Update Craftsman Profile
// ================================

const updateCraftsmanProfile = async (req, res) => {
    const client = await pool.connect();

    try {
        const userId = req.user.id;
        const { lat, lng, radius_km, services } = req.body;

        const craftsmanResult = await client.query(
            'SELECT id FROM craftsmen WHERE user_id = $1',
            [userId]
        );

        if (craftsmanResult.rows.length === 0) {
            return res.status(403).json({
                error: 'Not a craftsman'
            });
        }

        const craftsmanId = craftsmanResult.rows[0].id;

        if ((lat !== undefined) !== (lng !== undefined)) {
            return res.status(400).json({
                error: 'يجب إرسال خط العرض والطول معاً'
            });
        }

        if (
            lat !== undefined &&
            !validateCoordinates(lat, lng)
        ) {
            return res.status(400).json({
                error: 'الموقع الجغرافي غير صالح'
            });
        }

        if (
            radius_km !== undefined &&
            (!Number.isInteger(Number(radius_km)) ||
             Number(radius_km) < 1 ||
             Number(radius_km) > 100)
        ) {
            return res.status(400).json({
                error: 'نطاق البحث يجب أن يكون بين 1 و100 كم'
            });
        }

        if (
            services !== undefined &&
            (!Array.isArray(services) ||
             !services.every(
                 id => Number.isInteger(Number(id)) && Number(id) > 0
             ))
        ) {
            return res.status(400).json({
                error: 'قائمة الخدمات غير صالحة'
            });
        }

        await client.query('BEGIN');

        if (lat !== undefined) {
            await client.query(
                `UPDATE craftsmen
                 SET lat = $1, lng = $2
                 WHERE id = $3`,
                [Number(lat), Number(lng), craftsmanId]
            );
        }

        if (radius_km !== undefined) {
            await client.query(
                `UPDATE craftsmen
                 SET radius_km = $1
                 WHERE id = $2`,
                [Number(radius_km), craftsmanId]
            );
        }

        if (services !== undefined) {
            await client.query(
                'DELETE FROM craftsman_services WHERE craftsman_id = $1',
                [craftsmanId]
            );

            for (const serviceId of [...new Set(services.map(Number))]) {
                await client.query(
                    `INSERT INTO craftsman_services
                     (craftsman_id, service_id)
                     VALUES ($1, $2)`,
                    [craftsmanId, serviceId]
                );
            }
        }

        const updated = await client.query(
            `SELECT c.*,
                (
                    SELECT COALESCE(
                        json_agg(
                            json_build_object(
                                'id', s.id,
                                'name', s.name
                            )
                        ),
                        '[]'::json
                    )
                    FROM craftsman_services cs
                    JOIN services s ON s.id = cs.service_id
                    WHERE cs.craftsman_id = c.id
                ) AS services
             FROM craftsmen c
             WHERE c.id = $1`,
            [craftsmanId]
        );

        await client.query('COMMIT');

        return res.json({
            message: 'Craftsman profile updated',
            craftsman: updated.rows[0]
        });

    } catch (error) {
        await client.query('ROLLBACK');

        if (error.code === '23503') {
            return res.status(400).json({
                error: 'إحدى الخدمات المحددة غير موجودة'
            });
        }

        console.error('Update craftsman error:', error.message);

        return res.status(500).json({
            error: 'Server error'
        });

    } finally {
        client.release();
    }
};

// ================================
// Change Password
// ================================

const changePassword = async (req, res) => {
    try {
        const userId = req.user.id;
        const { currentPassword, newPassword } = req.body;

        if (!validatePassword(newPassword)) {
            return res.status(400).json({
                error: 'كلمة المرور الجديدة يجب أن تحتوي على 8 أحرف على الأقل'
            });
        }

        const result = await pool.query(
            'SELECT password FROM users WHERE id = $1',
            [userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: 'User not found'
            });
        }

        const validPassword = await bcrypt.compare(
            currentPassword,
            result.rows[0].password
        );

        if (!validPassword) {
            return res.status(401).json({
                error: 'كلمة المرور الحالية غير صحيحة'
            });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 12);

        await pool.query(
            'UPDATE users SET password = $1 WHERE id = $2',
            [hashedPassword, userId]
        );

        return res.json({
            message: 'تم تغيير كلمة المرور بنجاح'
        });

    } catch (error) {
        console.error('Change password error:', error.message);

        return res.status(500).json({
            error: 'Server error'
        });
    }
};

// ================================
// Password Recovery
// Temporarily disabled until SMS verification is configured
// ================================

const forgotPassword = async (req, res) => {
    return res.status(503).json({
        error: 'استعادة كلمة المرور غير متاحة حالياً. يرجى التواصل مع الدعم.'
    });
};

const resetPassword = async (req, res) => {
    return res.status(503).json({
        error: 'استعادة كلمة المرور غير متاحة حالياً. يرجى التواصل مع الدعم.'
    });
};

// Never allow password changes using phone number alone.
const setPassword = async (req, res) => {
    return res.status(410).json({
        error: 'هذا المسار غير متاح لأسباب أمنية'
    });
};

// ================================
// Exports
// ================================

module.exports = {
    register,
    login,
    getProfile,
    updateProfile,
    updateCraftsmanProfile,
    changePassword,
    forgotPassword,
    resetPassword,
    setPassword
};
