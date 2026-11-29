
const { Pool } = require('pg');
require('dotenv').config();

const isProduction = process.env.NODE_ENV === 'production';

const poolConfig = process.env.DATABASE_URL
    ? {
        connectionString: process.env.DATABASE_URL,
      }
    : {
        user: process.env.DB_USER,
        password: process.env.DB_PASSWORD,
        host: process.env.DB_HOST,
        port: Number(process.env.DB_PORT || 5432),
        database: process.env.DB_NAME,
      };

if (isProduction) {
    poolConfig.ssl = process.env.DB_CA_CERT
        ? {
            ca: process.env.DB_CA_CERT.replace(/\\n/g, '\n'),
            rejectUnauthorized: true,
          }
        : {
            rejectUnauthorized: false,
          };
}

const pool = new Pool({
    ...poolConfig,
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000,
});

pool.on('error', (err) => {
    console.error('Unexpected PostgreSQL pool error:', err.message);
});

const testConnection = async () => {
    let client;

    try {
        client = await pool.connect();
        await client.query('SELECT NOW()');
        console.log('Qareeb connected to PostgreSQL successfully');
    } catch (error) {
        console.error('Qareeb database connection error:', error.message);
    } finally {
        if (client) client.release();
    }
};

testConnection();

module.exports = pool;
