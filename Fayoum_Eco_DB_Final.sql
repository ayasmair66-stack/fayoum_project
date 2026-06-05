-- ============================================================
--  FAYOUM ECO TOUR DATABASE — FINAL VERSION
--  SQL Server | Security Level: HIGH
--  شامل كل التعديلات الصح + الشات بوت
-- ============================================================

-- ============================================================
-- 1. USERS
-- ============================================================
CREATE TABLE users (
    id              UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    full_name       NVARCHAR(150)    NOT NULL,
    email           NVARCHAR(255)    NOT NULL,
    password_hash   NVARCHAR(255)    NOT NULL,  -- bcrypt أو argon2 من الباك إند
    phone_encrypted NVARCHAR(500)    NULL,       -- AES-256 encrypted
    is_active       BIT              NOT NULL DEFAULT 1,
    failed_logins   TINYINT          NOT NULL DEFAULT 0,
    locked_until    DATETIME         NULL,
    email_verified  BIT              NOT NULL DEFAULT 0,
    deleted_at      DATETIME         NULL,
    created_at      DATETIME         NOT NULL DEFAULT GETDATE(),
    updated_at      DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_users       PRIMARY KEY (id),
    CONSTRAINT uq_users_email UNIQUE (email)
);
GO

-- email_normalized: يمنع تسجيل نفس الإيميل بأي شكل
ALTER TABLE users
ADD email_normalized AS LOWER(email);

CREATE UNIQUE INDEX uq_users_email_normalized
ON users (email_normalized)
WHERE deleted_at IS NULL;
GO

CREATE INDEX idx_users_email      ON users(email);
CREATE INDEX idx_users_active     ON users(is_active);
CREATE INDEX idx_users_deleted    ON users(deleted_at);
CREATE INDEX idx_users_created_at ON users(created_at);
GO

-- FIX: syntax صح للـ trigger
CREATE TRIGGER trg_users_updated_at
ON users AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE u
    SET updated_at = GETDATE()
    FROM users u
    JOIN inserted i ON u.id = i.id;
END;
GO

CREATE PROCEDURE sp_handle_failed_login
    @user_id UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE users
    SET
        failed_logins = failed_logins + 1,
        locked_until  = CASE
            WHEN failed_logins + 1 >= 5
            THEN DATEADD(MINUTE, 15, GETDATE())
            ELSE locked_until
        END,
        updated_at = GETDATE()
    WHERE id = @user_id;
END;
GO

CREATE PROCEDURE sp_handle_successful_login
    @user_id UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE users
    SET
        failed_logins = 0,
        locked_until  = NULL,
        updated_at    = GETDATE()
    WHERE id = @user_id;
END;
GO

-- ============================================================
-- 2. PROFILES
-- شامل الحقول الناقصة من صفحة البروفايل
-- ============================================================
CREATE TABLE profiles (
    id                 UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    user_id            UNIQUEIDENTIFIER NOT NULL,
    avatar_url         NVARCHAR(500)    NULL,       -- مسار الصورة على السيرفر
    country            NVARCHAR(100)    NULL,
    city               NVARCHAR(100)    NULL,        -- المدينة — كانت ناقصة
    preferred_language NVARCHAR(10)     NOT NULL DEFAULT 'ar', -- اللغة المفضلة
    date_of_birth      DATE             NULL,        -- تاريخ الميلاد — كان ناقص
    bio                NVARCHAR(MAX)    NULL,
    updated_at         DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_profiles     PRIMARY KEY (id),
    CONSTRAINT uq_profiles_user UNIQUE (user_id),
    CONSTRAINT fk_profiles_user FOREIGN KEY (user_id)
        REFERENCES users(id)
);
GO

CREATE TRIGGER trg_profiles_updated_at
ON profiles AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE p
    SET updated_at = GETDATE()
    FROM profiles p
    JOIN inserted i ON p.id = i.id;
END;
GO

-- ============================================================
-- 3. SESSIONS
-- شامل refresh token وبيانات الجهاز
-- ============================================================
CREATE TABLE sessions (
    id            UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    user_id       UNIQUEIDENTIFIER NOT NULL,
    token_hash    NVARCHAR(255)    NOT NULL,
    refresh_token NVARCHAR(255)    NULL,      -- refresh token للـ auth
    device_name   NVARCHAR(100)    NULL,      -- اسم الجهاز
    ip_address    NVARCHAR(45)     NOT NULL,
    user_agent    NVARCHAR(500)    NULL,
    revoked_at    DATETIME         NULL,      -- لو الـ session اتلغت
    expires_at    DATETIME         NOT NULL,
    created_at    DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_sessions       PRIMARY KEY (id),
    CONSTRAINT uq_sessions_token UNIQUE (token_hash),
    CONSTRAINT fk_sessions_user  FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE CASCADE
);
GO
CREATE INDEX idx_sessions_user    ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);
CREATE INDEX idx_sessions_revoked ON sessions(revoked_at);
GO

-- ============================================================
-- 4. AUDIT_LOGS
-- مع CHECK على JSON عشان نضمن البيانات صح
-- ============================================================
CREATE TABLE audit_logs (
    id         UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    user_id    UNIQUEIDENTIFIER NULL,
    action     NVARCHAR(50)     NOT NULL,
    table_name NVARCHAR(100)    NULL,
    record_id  UNIQUEIDENTIFIER NULL,
    old_data   NVARCHAR(MAX)    NULL CONSTRAINT chk_audit_old_json CHECK (old_data IS NULL OR ISJSON(old_data) = 1),
    new_data   NVARCHAR(MAX)    NULL CONSTRAINT chk_audit_new_json CHECK (new_data IS NULL OR ISJSON(new_data) = 1),
    ip_address NVARCHAR(45)     NULL,
    created_at DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_audit_logs PRIMARY KEY (id)
);
GO
CREATE INDEX idx_audit_user    ON audit_logs(user_id);
CREATE INDEX idx_audit_action  ON audit_logs(action);
CREATE INDEX idx_audit_table   ON audit_logs(table_name);
CREATE INDEX idx_audit_created ON audit_logs(created_at);
GO

-- ============================================================
-- 5. ROLES & PERMISSIONS
-- ============================================================
CREATE TABLE roles (
    id          UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    name        NVARCHAR(50)     NOT NULL,
    description NVARCHAR(255)    NULL,
    CONSTRAINT pk_roles      PRIMARY KEY (id),
    CONSTRAINT uq_roles_name UNIQUE (name)
);
GO

CREATE TABLE permissions (
    id          UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    name        NVARCHAR(100)    NOT NULL,
    description NVARCHAR(255)    NULL,
    CONSTRAINT pk_permissions      PRIMARY KEY (id),
    CONSTRAINT uq_permissions_name UNIQUE (name)
);
GO

CREATE TABLE role_permissions (
    role_id       UNIQUEIDENTIFIER NOT NULL,
    permission_id UNIQUEIDENTIFIER NOT NULL,
    CONSTRAINT pk_role_permissions PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_rp_role          FOREIGN KEY (role_id)       REFERENCES roles(id)       ON DELETE CASCADE,
    CONSTRAINT fk_rp_permission    FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
);
GO

CREATE TABLE user_roles (
    user_id     UNIQUEIDENTIFIER NOT NULL,
    role_id     UNIQUEIDENTIFIER NOT NULL,
    assigned_at DATETIME         NOT NULL DEFAULT GETDATE(),
    assigned_by UNIQUEIDENTIFIER NULL,
    CONSTRAINT pk_user_roles PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_ur_user    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_ur_role    FOREIGN KEY (role_id) REFERENCES roles(id)
);
GO

INSERT INTO roles (name, description) VALUES
    ('user',        'زائر عادي'),
    ('moderator',   'مشرف محتوى'),
    ('admin',       'مدير'),
    ('super_admin', 'مدير عام');
GO

INSERT INTO permissions (name, description) VALUES
    ('view_places',     'عرض الأماكن'),
    ('manage_places',   'إضافة وتعديل الأماكن'),
    ('view_bookings',   'عرض الحجوزات'),
    ('manage_bookings', 'إدارة الحجوزات'),
    ('approve_reviews', 'قبول التقييمات'),
    ('manage_users',    'إدارة المستخدمين'),
    ('manage_admins',   'إدارة الأدمن'),
    ('view_audit_logs', 'عرض سجل العمليات'),
    ('manage_content',  'إدارة المحتوى');
GO

-- ============================================================
-- 6. GOVERNORATES
-- ============================================================
CREATE TABLE governorates (
    id      UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    name_ar NVARCHAR(100)    NOT NULL,
    name_en NVARCHAR(100)    NOT NULL,
    CONSTRAINT pk_governorates PRIMARY KEY (id)
);
GO

-- ============================================================
-- 7. PLACES
-- ============================================================
CREATE TABLE places (
    id             UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    governorate_id UNIQUEIDENTIFIER NULL,
    name_ar        NVARCHAR(255)    NOT NULL,
    name_en        NVARCHAR(255)    NOT NULL,
    category       NVARCHAR(30)     NOT NULL
                       CONSTRAINT chk_places_category CHECK (category IN ('landmark','nature','historical','religious','entertainment','other')),
    description_ar NVARCHAR(MAX)    NULL,
    description_en NVARCHAR(MAX)    NULL,
    lat            DECIMAL(10,7)    NULL,
    lng            DECIMAL(10,7)    NULL,
    cover_image    NVARCHAR(500)    NULL,
    is_active      BIT              NOT NULL DEFAULT 1,
    deleted_at     DATETIME         NULL,
    created_at     DATETIME         NOT NULL DEFAULT GETDATE(),
    updated_at     DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_places PRIMARY KEY (id),
    CONSTRAINT fk_places_governorate FOREIGN KEY (governorate_id)
        REFERENCES governorates(id)
);
GO

CREATE FULLTEXT CATALOG ftCatalog AS DEFAULT;
GO
CREATE FULLTEXT INDEX ON places(name_ar, name_en)
KEY INDEX pk_places;
GO

CREATE INDEX idx_places_category  ON places(category);
CREATE INDEX idx_places_active    ON places(is_active);
CREATE INDEX idx_places_name_ar   ON places(name_ar);
CREATE INDEX idx_places_name_en   ON places(name_en);
CREATE INDEX idx_places_deleted   ON places(deleted_at);
CREATE INDEX idx_places_created   ON places(created_at);
GO

CREATE TRIGGER trg_places_updated_at
ON places AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE p
    SET updated_at = GETDATE()
    FROM places p
    JOIN inserted i ON p.id = i.id;
END;
GO

-- ============================================================
-- 8. VISITING_HOURS
-- ============================================================
CREATE TABLE visiting_hours (
    id          UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    place_id    UNIQUEIDENTIFIER NOT NULL,
    day_of_week TINYINT          NOT NULL
                    CONSTRAINT chk_vh_day CHECK (day_of_week BETWEEN 0 AND 6),
    open_time   TIME             NOT NULL,
    close_time  TIME             NOT NULL,
    best_season NVARCHAR(20)     NOT NULL DEFAULT 'all_year'
                    CONSTRAINT chk_vh_season CHECK (best_season IN ('all_year','spring','summer','autumn','winter')),
    notes_ar    NVARCHAR(500)    NULL,
    notes_en    NVARCHAR(500)    NULL,
    CONSTRAINT pk_visiting_hours PRIMARY KEY (id),
    CONSTRAINT fk_vh_place FOREIGN KEY (place_id)
        REFERENCES places(id) ON DELETE CASCADE
);
GO
CREATE INDEX idx_vh_place ON visiting_hours(place_id);
GO

-- ============================================================
-- 9. HOTELS
-- ============================================================
CREATE TABLE hotels (
    id             UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    place_id       UNIQUEIDENTIFIER NULL,
    name           NVARCHAR(255)    NOT NULL,
    description_ar NVARCHAR(MAX)    NULL,
    description_en NVARCHAR(MAX)    NULL,
    stars          TINYINT          NOT NULL DEFAULT 3
                       CONSTRAINT chk_hotels_stars CHECK (stars BETWEEN 1 AND 5),
    contact_phone  NVARCHAR(50)     NULL,
    address        NVARCHAR(500)    NULL,
    lat            DECIMAL(10,7)    NULL,
    lng            DECIMAL(10,7)    NULL,
    cover_image    NVARCHAR(500)    NULL,
    is_active      BIT              NOT NULL DEFAULT 1,
    deleted_at     DATETIME         NULL,
    created_at     DATETIME         NOT NULL DEFAULT GETDATE(),
    updated_at     DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_hotels PRIMARY KEY (id),
    CONSTRAINT fk_hotels_place FOREIGN KEY (place_id)
        REFERENCES places(id)
);
GO
CREATE INDEX idx_hotels_stars   ON hotels(stars);
CREATE INDEX idx_hotels_active  ON hotels(is_active);
CREATE INDEX idx_hotels_name    ON hotels(name);
CREATE INDEX idx_hotels_deleted ON hotels(deleted_at);
CREATE INDEX idx_hotels_created ON hotels(created_at);
GO

CREATE TRIGGER trg_hotels_updated_at
ON hotels AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE h
    SET updated_at = GETDATE()
    FROM hotels h
    JOIN inserted i ON h.id = i.id;
END;
GO

-- ============================================================
-- 10. HOTEL_ROOMS
-- ============================================================
CREATE TABLE hotel_rooms (
    id              UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    hotel_id        UNIQUEIDENTIFIER NOT NULL,
    room_type       NVARCHAR(100)    NOT NULL,
    price_per_night DECIMAL(10,2)    NOT NULL,
    capacity        TINYINT          NOT NULL DEFAULT 2,
    available_count SMALLINT         NOT NULL DEFAULT 0,
    description_ar  NVARCHAR(500)    NULL,
    description_en  NVARCHAR(500)    NULL,
    deleted_at      DATETIME         NULL,
    CONSTRAINT pk_hotel_rooms PRIMARY KEY (id),
    CONSTRAINT fk_rooms_hotel FOREIGN KEY (hotel_id)
        REFERENCES hotels(id) ON DELETE CASCADE
);
GO
CREATE INDEX idx_rooms_hotel   ON hotel_rooms(hotel_id);
CREATE INDEX idx_rooms_deleted ON hotel_rooms(deleted_at);
GO

-- ============================================================
-- 11. RESTAURANTS
-- ============================================================
CREATE TABLE restaurants (
    id             UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    place_id       UNIQUEIDENTIFIER NULL,
    name           NVARCHAR(255)    NOT NULL,
    description_ar NVARCHAR(MAX)    NULL,
    description_en NVARCHAR(MAX)    NULL,
    cuisine_type   NVARCHAR(30)     NOT NULL DEFAULT 'egyptian'
                       CONSTRAINT chk_rest_cuisine CHECK (cuisine_type IN ('egyptian','seafood','international','fast_food','cafe','other')),
    avg_price      DECIMAL(10,2)    NULL,
    contact_phone  NVARCHAR(50)     NULL,
    address        NVARCHAR(500)    NULL,
    lat            DECIMAL(10,7)    NULL,
    lng            DECIMAL(10,7)    NULL,
    cover_image    NVARCHAR(500)    NULL,
    is_active      BIT              NOT NULL DEFAULT 1,
    deleted_at     DATETIME         NULL,
    created_at     DATETIME         NOT NULL DEFAULT GETDATE(),
    updated_at     DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_restaurants PRIMARY KEY (id),
    CONSTRAINT fk_restaurants_place FOREIGN KEY (place_id)
        REFERENCES places(id)
);
GO
CREATE INDEX idx_restaurants_cuisine ON restaurants(cuisine_type);
CREATE INDEX idx_restaurants_active  ON restaurants(is_active);
CREATE INDEX idx_restaurants_name    ON restaurants(name);
CREATE INDEX idx_restaurants_deleted ON restaurants(deleted_at);
CREATE INDEX idx_restaurants_created ON restaurants(created_at);
GO

CREATE TRIGGER trg_restaurants_updated_at
ON restaurants AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE r
    SET updated_at = GETDATE()
    FROM restaurants r
    JOIN inserted i ON r.id = i.id;
END;
GO

-- ============================================================
-- 12. TRIPS
-- ============================================================
CREATE TABLE trips (
    id               UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    place_id         UNIQUEIDENTIFIER NULL,
    name_ar          NVARCHAR(255)    NOT NULL,
    name_en          NVARCHAR(255)    NOT NULL,
    description_ar   NVARCHAR(MAX)    NULL,
    description_en   NVARCHAR(MAX)    NULL,
    price_per_person DECIMAL(10,2)    NOT NULL,
    max_persons      SMALLINT         NULL,
    cover_image      NVARCHAR(500)    NULL,
    is_active        BIT              NOT NULL DEFAULT 1,
    deleted_at       DATETIME         NULL,
    created_at       DATETIME         NOT NULL DEFAULT GETDATE(),
    updated_at       DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_trips PRIMARY KEY (id),
    CONSTRAINT fk_trips_place FOREIGN KEY (place_id)
        REFERENCES places(id)
);
GO
CREATE INDEX idx_trips_active  ON trips(is_active);
CREATE INDEX idx_trips_name_ar ON trips(name_ar);
CREATE INDEX idx_trips_deleted ON trips(deleted_at);
CREATE INDEX idx_trips_created ON trips(created_at);
GO

CREATE TRIGGER trg_trips_updated_at
ON trips AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE t
    SET updated_at = GETDATE()
    FROM trips t
    JOIN inserted i ON t.id = i.id;
END;
GO

-- ============================================================
-- 13. BOOKINGS
-- ============================================================
CREATE TABLE bookings (
    id                UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    user_id           UNIQUEIDENTIFIER NOT NULL,
    booking_type      NVARCHAR(20)     NOT NULL
                          CONSTRAINT chk_bookings_type CHECK (booking_type IN ('hotel','trip','place','restaurant')),
    total_price       DECIMAL(10,2)    NULL,
    status            NVARCHAR(20)     NOT NULL DEFAULT 'pending'
                          CONSTRAINT chk_bookings_status CHECK (status IN ('pending','confirmed','cancelled','completed')),
    confirmation_code NVARCHAR(20)     NOT NULL,
    notes             NVARCHAR(MAX)    NULL,
    deleted_at        DATETIME         NULL,
    created_at        DATETIME         NOT NULL DEFAULT GETDATE(),
    updated_at        DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_bookings      PRIMARY KEY (id),
    CONSTRAINT uq_bookings_code UNIQUE (confirmation_code),
    CONSTRAINT fk_bookings_user FOREIGN KEY (user_id)
        REFERENCES users(id)
);
GO
CREATE INDEX idx_bookings_user    ON bookings(user_id);
CREATE INDEX idx_bookings_type    ON bookings(booking_type);
CREATE INDEX idx_bookings_status  ON bookings(status);
CREATE INDEX idx_bookings_deleted ON bookings(deleted_at);
CREATE INDEX idx_bookings_created ON bookings(created_at);
GO

CREATE TRIGGER trg_bookings_updated_at
ON bookings AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE b
    SET updated_at = GETDATE()
    FROM bookings b
    JOIN inserted i ON b.id = i.id;
END;
GO

-- ============================================================
-- 14. HOTEL_BOOKINGS
-- ============================================================
CREATE TABLE hotel_bookings (
    id         UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    booking_id UNIQUEIDENTIFIER NOT NULL,
    room_id    UNIQUEIDENTIFIER NOT NULL,
    check_in   DATE             NOT NULL,
    check_out  DATE             NOT NULL,
    CONSTRAINT pk_hotel_bookings PRIMARY KEY (id),
    CONSTRAINT uq_hb_booking     UNIQUE (booking_id),
    CONSTRAINT chk_hb_dates      CHECK (check_out > check_in),
    CONSTRAINT fk_hb_booking     FOREIGN KEY (booking_id)
        REFERENCES bookings(id) ON DELETE CASCADE,
    CONSTRAINT fk_hb_room        FOREIGN KEY (room_id)
        REFERENCES hotel_rooms(id)
);
GO
CREATE INDEX idx_hb_room     ON hotel_bookings(room_id);
CREATE INDEX idx_hb_checkin  ON hotel_bookings(check_in);
CREATE INDEX idx_hb_checkout ON hotel_bookings(check_out);
GO

CREATE TRIGGER trg_prevent_duplicate_hotel_booking
ON hotel_bookings AFTER INSERT, UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF EXISTS (
        SELECT 1
        FROM hotel_bookings hb
        JOIN inserted i ON hb.room_id = i.room_id
        WHERE hb.id <> i.id
          AND hb.check_in  < i.check_out
          AND hb.check_out > i.check_in
          AND EXISTS (
              SELECT 1 FROM bookings b
              WHERE b.id = hb.booking_id
                AND b.status NOT IN ('cancelled')
                AND b.deleted_at IS NULL
          )
    )
    BEGIN
        RAISERROR('هذه الغرفة محجوزة بالفعل في هذه الفترة', 16, 1);
        ROLLBACK TRANSACTION;
    END
END;
GO

-- ============================================================
-- 15. TRIP_BOOKINGS
-- ============================================================
CREATE TABLE trip_bookings (
    id            UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    booking_id    UNIQUEIDENTIFIER NOT NULL,
    trip_id       UNIQUEIDENTIFIER NOT NULL,
    visit_date    DATE             NOT NULL,
    persons_count TINYINT          NOT NULL DEFAULT 1
                      CONSTRAINT chk_tb_persons CHECK (persons_count >= 1),
    CONSTRAINT pk_trip_bookings PRIMARY KEY (id),
    CONSTRAINT uq_tb_booking    UNIQUE (booking_id),
    CONSTRAINT fk_tb_booking    FOREIGN KEY (booking_id)
        REFERENCES bookings(id) ON DELETE CASCADE,
    CONSTRAINT fk_tb_trip       FOREIGN KEY (trip_id)
        REFERENCES trips(id)
);
GO
CREATE INDEX idx_tb_trip       ON trip_bookings(trip_id);
CREATE INDEX idx_tb_visit_date ON trip_bookings(visit_date);
GO

-- ============================================================
-- 16. PLACE_BOOKINGS
-- ============================================================
CREATE TABLE place_bookings (
    id            UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    booking_id    UNIQUEIDENTIFIER NOT NULL,
    place_id      UNIQUEIDENTIFIER NOT NULL,
    visit_date    DATE             NOT NULL,
    visit_time    TIME             NULL,
    persons_count TINYINT          NOT NULL DEFAULT 1,
    CONSTRAINT pk_place_bookings PRIMARY KEY (id),
    CONSTRAINT uq_pb_booking     UNIQUE (booking_id),
    CONSTRAINT fk_pb_booking     FOREIGN KEY (booking_id)
        REFERENCES bookings(id) ON DELETE CASCADE,
    CONSTRAINT fk_pb_place       FOREIGN KEY (place_id)
        REFERENCES places(id)
);
GO
CREATE INDEX idx_pb_place      ON place_bookings(place_id);
CREATE INDEX idx_pb_visit_date ON place_bookings(visit_date);
GO

-- ============================================================
-- 17. RESTAURANT_BOOKINGS
-- ============================================================
CREATE TABLE restaurant_bookings (
    id            UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    booking_id    UNIQUEIDENTIFIER NOT NULL,
    restaurant_id UNIQUEIDENTIFIER NOT NULL,
    visit_date    DATE             NOT NULL,
    visit_time    TIME             NOT NULL,
    persons_count TINYINT          NOT NULL DEFAULT 1,
    CONSTRAINT pk_restaurant_bookings PRIMARY KEY (id),
    CONSTRAINT uq_rb_booking          UNIQUE (booking_id),
    CONSTRAINT fk_rb_booking          FOREIGN KEY (booking_id)
        REFERENCES bookings(id) ON DELETE CASCADE,
    CONSTRAINT fk_rb_restaurant       FOREIGN KEY (restaurant_id)
        REFERENCES restaurants(id)
);
GO
CREATE INDEX idx_rb_restaurant ON restaurant_bookings(restaurant_id);
CREATE INDEX idx_rb_visit_date ON restaurant_bookings(visit_date);
GO

-- ============================================================
-- 18. BOOKING_GUESTS
-- ============================================================
CREATE TABLE booking_guests (
    id                    UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    booking_id            UNIQUEIDENTIFIER NOT NULL,
    full_name             NVARCHAR(255)    NOT NULL,
    national_id_encrypted NVARCHAR(500)    NULL,
    nationality           NVARCHAR(100)    NULL,
    person_type           NVARCHAR(10)     NOT NULL DEFAULT 'adult'
                              CONSTRAINT chk_bg_type CHECK (person_type IN ('adult','child','infant')),
    phone_encrypted       NVARCHAR(500)    NULL,
    CONSTRAINT pk_booking_guests PRIMARY KEY (id),
    CONSTRAINT fk_bg_booking     FOREIGN KEY (booking_id)
        REFERENCES bookings(id) ON DELETE CASCADE
);
GO
CREATE INDEX idx_bg_booking ON booking_guests(booking_id);
GO

-- ============================================================
-- 19. PAYMENTS
-- شامل transaction_id و currency و paid_at
-- ============================================================
CREATE TABLE payments (
    id               UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    booking_id       UNIQUEIDENTIFIER NOT NULL,
    method           NVARCHAR(20)     NOT NULL
                         CONSTRAINT chk_payments_method CHECK (method IN ('card','bank_transfer','cash')),
    amount           DECIMAL(10,2)    NOT NULL,
    currency         NVARCHAR(10)     NOT NULL DEFAULT 'EGP',
    status           NVARCHAR(20)     NOT NULL DEFAULT 'pending'
                         CONSTRAINT chk_payments_status CHECK (status IN ('pending','completed','failed','refunded')),
    transaction_id   NVARCHAR(255)    NULL,    -- ID من بوابة الدفع
    gateway_response NVARCHAR(MAX)    NULL,    -- رد بوابة الدفع كامل
    paid_at          DATETIME         NULL,    -- وقت الدفع الفعلي
    created_at       DATETIME         NOT NULL DEFAULT GETDATE(),
    updated_at       DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_payments         PRIMARY KEY (id),
    CONSTRAINT fk_payments_booking FOREIGN KEY (booking_id)
        REFERENCES bookings(id)
);
GO
CREATE INDEX idx_payments_booking ON payments(booking_id);
CREATE INDEX idx_payments_status  ON payments(status);
CREATE INDEX idx_payments_created ON payments(created_at);
GO

CREATE TRIGGER trg_payments_updated_at
ON payments AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE p
    SET updated_at = GETDATE()
    FROM payments p
    JOIN inserted i ON p.id = i.id;
END;
GO

-- ============================================================
-- 20. CARD_PAYMENTS
-- ============================================================
CREATE TABLE card_payments (
    id          UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    payment_id  UNIQUEIDENTIFIER NOT NULL,
    card_holder NVARCHAR(150)    NOT NULL,
    last4       NCHAR(4)         NOT NULL,
    CONSTRAINT pk_card_payments PRIMARY KEY (id),
    CONSTRAINT uq_cp_payment    UNIQUE (payment_id),
    CONSTRAINT fk_cp_payment    FOREIGN KEY (payment_id)
        REFERENCES payments(id) ON DELETE CASCADE
);
GO

-- ============================================================
-- 21. BANK_TRANSFERS
-- ============================================================
CREATE TABLE bank_transfers (
    id           UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    payment_id   UNIQUEIDENTIFIER NOT NULL,
    bank_name    NVARCHAR(100)    NOT NULL,
    account_name NVARCHAR(150)    NOT NULL,
    reference    NVARCHAR(100)    NOT NULL,
    CONSTRAINT pk_bank_transfers PRIMARY KEY (id),
    CONSTRAINT uq_bt_payment     UNIQUE (payment_id),
    CONSTRAINT fk_bt_payment     FOREIGN KEY (payment_id)
        REFERENCES payments(id) ON DELETE CASCADE
);
GO

-- ============================================================
-- STORED PROCEDURE: sp_create_hotel_booking
-- ============================================================
CREATE PROCEDURE sp_create_hotel_booking
    @user_id     UNIQUEIDENTIFIER,
    @room_id     UNIQUEIDENTIFIER,
    @check_in    DATE,
    @check_out   DATE,
    @total_price DECIMAL(10,2),
    @method      NVARCHAR(20) = 'cash'
AS
BEGIN
    SET NOCOUNT ON;

    IF @method NOT IN ('card', 'bank_transfer', 'cash')
    BEGIN
        RAISERROR('طريقة الدفع غير صحيحة', 16, 1);
        RETURN;
    END

    BEGIN TRY
        BEGIN TRANSACTION;

        DECLARE @booking_id UNIQUEIDENTIFIER = NEWID();

        -- confirmation_code واضح وفريد
        DECLARE @code NVARCHAR(20) = 'FYM-' +
            CAST(YEAR(GETDATE()) AS NVARCHAR(4)) + '-' +
            RIGHT('00000' + CAST(ABS(CHECKSUM(NEWID())) % 100000 AS NVARCHAR(5)), 5);

        INSERT INTO bookings (id, user_id, booking_type, total_price, status, confirmation_code)
        VALUES (@booking_id, @user_id, 'hotel', @total_price, 'pending', @code);

        INSERT INTO hotel_bookings (booking_id, room_id, check_in, check_out)
        VALUES (@booking_id, @room_id, @check_in, @check_out);

        INSERT INTO payments (booking_id, method, amount, status)
        VALUES (@booking_id, @method, @total_price, 'pending');

        COMMIT;

        SELECT @code AS confirmation_code, @booking_id AS booking_id;

    END TRY
    BEGIN CATCH
        ROLLBACK;
        THROW;
    END CATCH
END;
GO

-- ============================================================
-- REVIEWS — جداول منفصلة
-- ============================================================

-- 22. PLACE_REVIEWS
CREATE TABLE place_reviews (
    id          UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    user_id     UNIQUEIDENTIFIER NOT NULL,
    place_id    UNIQUEIDENTIFIER NOT NULL,
    rating      TINYINT          NOT NULL CONSTRAINT chk_pr_rating CHECK (rating BETWEEN 1 AND 5),
    comment     NVARCHAR(MAX)    NULL,
    is_approved BIT              NOT NULL DEFAULT 0,
    created_at  DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_place_reviews PRIMARY KEY (id),
    CONSTRAINT uq_place_reviews UNIQUE (user_id, place_id),
    CONSTRAINT fk_pr_user       FOREIGN KEY (user_id)  REFERENCES users(id)  ON DELETE CASCADE,
    CONSTRAINT fk_pr_place      FOREIGN KEY (place_id) REFERENCES places(id)
);
GO
CREATE INDEX idx_pr_place    ON place_reviews(place_id);
CREATE INDEX idx_pr_approved ON place_reviews(is_approved);
GO

-- 23. HOTEL_REVIEWS
CREATE TABLE hotel_reviews (
    id          UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    user_id     UNIQUEIDENTIFIER NOT NULL,
    hotel_id    UNIQUEIDENTIFIER NOT NULL,
    rating      TINYINT          NOT NULL CONSTRAINT chk_hr_rating CHECK (rating BETWEEN 1 AND 5),
    comment     NVARCHAR(MAX)    NULL,
    is_approved BIT              NOT NULL DEFAULT 0,
    created_at  DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_hotel_reviews PRIMARY KEY (id),
    CONSTRAINT uq_hotel_reviews UNIQUE (user_id, hotel_id),
    CONSTRAINT fk_hr_user       FOREIGN KEY (user_id)  REFERENCES users(id)  ON DELETE CASCADE,
    CONSTRAINT fk_hr_hotel      FOREIGN KEY (hotel_id) REFERENCES hotels(id)
);
GO
CREATE INDEX idx_hr_hotel    ON hotel_reviews(hotel_id);
CREATE INDEX idx_hr_approved ON hotel_reviews(is_approved);
GO

-- 24. RESTAURANT_REVIEWS
CREATE TABLE restaurant_reviews (
    id            UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    user_id       UNIQUEIDENTIFIER NOT NULL,
    restaurant_id UNIQUEIDENTIFIER NOT NULL,
    rating        TINYINT          NOT NULL CONSTRAINT chk_rr_rating CHECK (rating BETWEEN 1 AND 5),
    comment       NVARCHAR(MAX)    NULL,
    is_approved   BIT              NOT NULL DEFAULT 0,
    created_at    DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_restaurant_reviews PRIMARY KEY (id),
    CONSTRAINT uq_restaurant_reviews UNIQUE (user_id, restaurant_id),
    CONSTRAINT fk_rr_user            FOREIGN KEY (user_id)       REFERENCES users(id)       ON DELETE CASCADE,
    CONSTRAINT fk_rr_restaurant      FOREIGN KEY (restaurant_id) REFERENCES restaurants(id)
);
GO
CREATE INDEX idx_rr_restaurant ON restaurant_reviews(restaurant_id);
CREATE INDEX idx_rr_approved   ON restaurant_reviews(is_approved);
GO

-- 25. TRIP_REVIEWS
CREATE TABLE trip_reviews (
    id          UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    user_id     UNIQUEIDENTIFIER NOT NULL,
    trip_id     UNIQUEIDENTIFIER NOT NULL,
    rating      TINYINT          NOT NULL CONSTRAINT chk_tr_rating CHECK (rating BETWEEN 1 AND 5),
    comment     NVARCHAR(MAX)    NULL,
    is_approved BIT              NOT NULL DEFAULT 0,
    created_at  DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_trip_reviews PRIMARY KEY (id),
    CONSTRAINT uq_trip_reviews UNIQUE (user_id, trip_id),
    CONSTRAINT fk_tr_user      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_tr_trip      FOREIGN KEY (trip_id) REFERENCES trips(id)
);
GO
CREATE INDEX idx_tr_trip     ON trip_reviews(trip_id);
CREATE INDEX idx_tr_approved ON trip_reviews(is_approved);
GO

-- ============================================================
-- FAVORITES — جداول منفصلة
-- ============================================================

-- 26. PLACE_FAVORITES
CREATE TABLE place_favorites (
    user_id    UNIQUEIDENTIFIER NOT NULL,
    place_id   UNIQUEIDENTIFIER NOT NULL,
    created_at DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_place_favorites PRIMARY KEY (user_id, place_id),
    CONSTRAINT fk_pf_user         FOREIGN KEY (user_id)  REFERENCES users(id)  ON DELETE CASCADE,
    CONSTRAINT fk_pf_place        FOREIGN KEY (place_id) REFERENCES places(id)
);
GO

-- 27. HOTEL_FAVORITES
CREATE TABLE hotel_favorites (
    user_id    UNIQUEIDENTIFIER NOT NULL,
    hotel_id   UNIQUEIDENTIFIER NOT NULL,
    created_at DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_hotel_favorites PRIMARY KEY (user_id, hotel_id),
    CONSTRAINT fk_hf_user         FOREIGN KEY (user_id)  REFERENCES users(id)  ON DELETE CASCADE,
    CONSTRAINT fk_hf_hotel        FOREIGN KEY (hotel_id) REFERENCES hotels(id)
);
GO

-- 28. RESTAURANT_FAVORITES
CREATE TABLE restaurant_favorites (
    user_id       UNIQUEIDENTIFIER NOT NULL,
    restaurant_id UNIQUEIDENTIFIER NOT NULL,
    created_at    DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_restaurant_favorites PRIMARY KEY (user_id, restaurant_id),
    CONSTRAINT fk_rf_user              FOREIGN KEY (user_id)       REFERENCES users(id)       ON DELETE CASCADE,
    CONSTRAINT fk_rf_restaurant        FOREIGN KEY (restaurant_id) REFERENCES restaurants(id)
);
GO

-- 29. TRIP_FAVORITES
CREATE TABLE trip_favorites (
    user_id    UNIQUEIDENTIFIER NOT NULL,
    trip_id    UNIQUEIDENTIFIER NOT NULL,
    created_at DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_trip_favorites PRIMARY KEY (user_id, trip_id),
    CONSTRAINT fk_tf_user        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_tf_trip        FOREIGN KEY (trip_id) REFERENCES trips(id)
);
GO

-- ============================================================
-- 30. INSTRUCTIONS
-- ============================================================
CREATE TABLE instructions (
    id            UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    title_ar      NVARCHAR(255)    NOT NULL,
    title_en      NVARCHAR(255)    NOT NULL,
    content_ar    NVARCHAR(MAX)    NOT NULL,
    content_en    NVARCHAR(MAX)    NOT NULL,
    category      NVARCHAR(100)    NULL,
    display_order SMALLINT         NOT NULL DEFAULT 0,
    is_active     BIT              NOT NULL DEFAULT 1,
    updated_at    DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_instructions PRIMARY KEY (id)
);
GO
CREATE INDEX idx_instructions_order  ON instructions(display_order);
CREATE INDEX idx_instructions_active ON instructions(is_active);
GO

CREATE TRIGGER trg_instructions_updated_at
ON instructions AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE ins
    SET updated_at = GETDATE()
    FROM instructions ins
    JOIN inserted i ON ins.id = i.id;
END;
GO

-- ============================================================
-- 31. CHATBOT TABLES
-- الحالة الأولى: أسئلة عامة عن الفيوم
-- الحالة التانية: بيانات حقيقية من الداتا بيز
-- ============================================================

-- جلسات الشات بوت
CREATE TABLE chat_sessions (
    id         UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    user_id    UNIQUEIDENTIFIER NULL,      -- NULL لو زائر مش مسجل
    created_at DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_chat_sessions PRIMARY KEY (id),
    CONSTRAINT fk_chat_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE SET NULL
);
GO
CREATE INDEX idx_chat_sessions_user ON chat_sessions(user_id);
GO

-- رسائل الشات بوت — بتحفظ المحادثة كاملة
CREATE TABLE chat_messages (
    id         UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    session_id UNIQUEIDENTIFIER NOT NULL,
    role       NVARCHAR(10)     NOT NULL
                   CONSTRAINT chk_msg_role CHECK (role IN ('user','assistant')),
    content    NVARCHAR(MAX)    NOT NULL,
    created_at DATETIME         NOT NULL DEFAULT GETDATE(),
    CONSTRAINT pk_chat_messages PRIMARY KEY (id),
    CONSTRAINT fk_chat_session  FOREIGN KEY (session_id)
        REFERENCES chat_sessions(id) ON DELETE CASCADE
);
GO
CREATE INDEX idx_chat_messages_session ON chat_messages(session_id);
CREATE INDEX idx_chat_messages_created ON chat_messages(created_at);
GO

-- الـ Procedures اللي الشات بوت مسموحله يستخدمها بس
-- الحالة التانية: بيانات حقيقية بطريقة آمنة
CREATE TABLE ai_allowed_queries (
    id          UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
    query_name  NVARCHAR(100)    NOT NULL,
    description NVARCHAR(255)    NULL,
    is_active   BIT              NOT NULL DEFAULT 1,
    CONSTRAINT pk_ai_queries      PRIMARY KEY (id),
    CONSTRAINT uq_ai_query_name   UNIQUE (query_name)
);
GO

INSERT INTO ai_allowed_queries (query_name, description) VALUES
    ('sp_ai_get_hotels',         'جلب الفنادق بالنجوم'),
    ('sp_ai_check_availability', 'التحقق من الأوض الفاضية'),
    ('sp_ai_get_restaurants',    'جلب المطاعم بالنوع'),
    ('sp_ai_get_places',         'جلب الأماكن السياحية');
GO

-- Stored Procedures للشات بوت — الحالة التانية
CREATE PROCEDURE sp_ai_get_hotels
    @min_stars TINYINT = 1,
    @max_stars TINYINT = 5
AS
BEGIN
    SET NOCOUNT ON;
    SELECT name, stars, address, contact_phone
    FROM hotels
    WHERE stars BETWEEN @min_stars AND @max_stars
      AND is_active = 1
      AND deleted_at IS NULL;
END;
GO

CREATE PROCEDURE sp_ai_check_availability
    @check_in  DATE,
    @check_out DATE
AS
BEGIN
    SET NOCOUNT ON;
    SELECT h.name AS hotel_name,
           r.room_type,
           r.price_per_night,
           r.capacity
    FROM hotel_rooms r
    JOIN hotels h ON r.hotel_id = h.id
    WHERE r.deleted_at IS NULL
      AND r.available_count > 0
      AND r.id NOT IN (
          SELECT hb.room_id
          FROM hotel_bookings hb
          JOIN bookings b ON b.id = hb.booking_id
          WHERE b.status NOT IN ('cancelled')
            AND b.deleted_at IS NULL
            AND hb.check_in  < @check_out
            AND hb.check_out > @check_in
      );
END;
GO

CREATE PROCEDURE sp_ai_get_restaurants
    @cuisine_type NVARCHAR(30) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SELECT name, cuisine_type, avg_price, address
    FROM restaurants
    WHERE is_active = 1
      AND deleted_at IS NULL
      AND (@cuisine_type IS NULL OR cuisine_type = @cuisine_type);
END;
GO

CREATE PROCEDURE sp_ai_get_places
    @category NVARCHAR(30) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SELECT name_ar, name_en, category, description_ar, lat, lng
    FROM places
    WHERE is_active = 1
      AND deleted_at IS NULL
      AND (@category IS NULL OR category = @category);
END;
GO

-- ============================================================
-- 32. DB USERS — Principle of Least Privilege
-- ============================================================
CREATE LOGIN Aya_Samir WITH PASSWORD = 'CHANGE_TO_STRONG_PASSWORD_1';
CREATE USER  Aya_Samir FOR LOGIN Aya_Samir;
ALTER ROLE db_datawriter ADD MEMBER Aya_Samir;
ALTER ROLE db_datareader ADD MEMBER Aya_Samir;
GO

CREATE LOGIN Aya_Hagag WITH PASSWORD = 'CHANGE_TO_STRONG_PASSWORD_2';
CREATE USER  Aya_Hagag FOR LOGIN Aya_Hagag;
ALTER ROLE db_datareader ADD MEMBER Aya_Hagag;
GO

-- ============================================================
-- 33. CHECK على الأسعار
-- ============================================================
ALTER TABLE hotel_rooms
ADD CONSTRAINT chk_room_price CHECK (price_per_night > 0);

ALTER TABLE trips
ADD CONSTRAINT chk_trip_price CHECK (price_per_person > 0);

ALTER TABLE payments
ADD CONSTRAINT chk_payment_amount CHECK (amount > 0);
GO

-- ============================================================
-- 34. AUDIT TRIGGERS
-- ============================================================
CREATE TRIGGER trg_users_audit
ON users AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    INSERT INTO audit_logs (user_id, action, table_name, record_id, old_data, new_data)
    SELECT i.id, 'UPDATE', 'users', i.id,
        (SELECT d.email, d.is_active, d.deleted_at FOR JSON PATH, WITHOUT_ARRAY_WRAPPER),
        (SELECT i.email, i.is_active, i.deleted_at FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
    FROM inserted i JOIN deleted d ON i.id = d.id;
END;
GO

CREATE TRIGGER trg_bookings_audit_insert
ON bookings AFTER INSERT
AS
BEGIN
    SET NOCOUNT ON;
    INSERT INTO audit_logs (user_id, action, table_name, record_id, new_data)
    SELECT i.user_id, 'INSERT', 'bookings', i.id,
        (SELECT i.booking_type, i.status, i.total_price, i.confirmation_code
         FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
    FROM inserted i;
END;
GO

CREATE TRIGGER trg_bookings_audit_status
ON bookings AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF UPDATE(status)
    BEGIN
        INSERT INTO audit_logs (user_id, action, table_name, record_id, old_data, new_data)
        SELECT i.user_id, 'STATUS_CHANGE', 'bookings', i.id,
            (SELECT d.status FOR JSON PATH, WITHOUT_ARRAY_WRAPPER),
            (SELECT i.status FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
        FROM inserted i JOIN deleted d ON i.id = d.id
        WHERE i.status <> d.status;
    END
END;
GO

CREATE TRIGGER trg_payments_audit
ON payments AFTER INSERT
AS
BEGIN
    SET NOCOUNT ON;
    INSERT INTO audit_logs (user_id, action, table_name, record_id, new_data)
    SELECT NULL, 'INSERT', 'payments', i.id,
        (SELECT i.booking_id, i.method, i.amount, i.status
         FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
    FROM inserted i;
END;
GO

CREATE TRIGGER trg_user_roles_audit
ON user_roles AFTER INSERT
AS
BEGIN
    SET NOCOUNT ON;
    INSERT INTO audit_logs (user_id, action, table_name, record_id, new_data)
    SELECT i.user_id, 'ROLE_ASSIGNED', 'user_roles', i.user_id,
        (SELECT i.role_id, i.assigned_by FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
    FROM inserted i;
END;
GO

-- ============================================================
-- 35. STORED PROCEDURE: sp_get_places (Pagination)
-- ============================================================
CREATE PROCEDURE sp_get_places
    @page      INT = 1,
    @page_size INT = 10
AS
BEGIN
    SET NOCOUNT ON;
    SELECT *
    FROM places
    WHERE is_active = 1 AND deleted_at IS NULL
    ORDER BY created_at DESC
    OFFSET (@page - 1) * @page_size ROWS
    FETCH NEXT @page_size ROWS ONLY;
END;
GO





-- إنشاء الـ Login
CREATE LOGIN Mohamed_Talaat WITH PASSWORD = '("Mo7amed.El-5oly")';
CREATE USER  Mohamed_Talaat FOR LOGIN Mohamed_Talaat;
ALTER ROLE db_datawriter ADD MEMBER Mohamed_Talaat;
ALTER ROLE db_datareader ADD MEMBER Mohamed_Talaat;
GO

-- إضافته كـ super_admin في جدول user_roles
DECLARE @user_id    UNIQUEIDENTIFIER = NEWID();
DECLARE @role_id    UNIQUEIDENTIFIER;

-- أول حاجة: نضيف اليوزر في جدول users
INSERT INTO users (id, full_name, email, password_hash, is_active, email_verified)
VALUES (
    @user_id,
    'Mohamed Talaat',
    'mohamed.tal3at.08@gmail.com', 
    'HASHED_PASSWORD_FROM_BACKEND', -- الباك إند هيعمل الـ hash
    1,
    1
);

-- بعدين: نجيب الـ role_id بتاع super_admin
SELECT @role_id = id FROM roles WHERE name = 'super_admin';

-- وأخيراً: نضيفه كـ super_admin
INSERT INTO user_roles (user_id, role_id, assigned_by)
VALUES (@user_id, @role_id, @user_id);
GO


-- ============================================================
-- END OF SCHEMA — FINAL VERSION
-- ============================================================