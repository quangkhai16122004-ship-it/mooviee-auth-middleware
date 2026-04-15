const jwt = require('jsonwebtoken');

const ACCESS_TOKEN_TYPE = 'access';

/**
 * A minimal operational error that carries an HTTP status code.
 * Services' errorConverter will preserve statusCode and isOperational
 * even when the error is not an instance of their own ApiError class.
 */
class AuthError extends Error {
    constructor(statusCode, message) {
        super(message);
        this.statusCode = statusCode;
        this.isOperational = true;
        Error.captureStackTrace(this, this.constructor);
    }
}

/**
 * Creates an Express JWT authentication middleware.
 *
 * @param {string} jwtSecret - The secret used to verify JWT tokens.
 *   Must match the secret used by the auth-service to sign tokens.
 * @returns {function} Express middleware (req, res, next)
 *
 * On success: sets req.user = { id: <userId> } and calls next().
 * On failure: calls next() with a 401 AuthError.
 */
const createAuthMiddleware = (jwtSecret) => {
    if (!jwtSecret) {
        throw new Error('[mooviee-auth-middleware] jwtSecret is required');
    }

    return (req, res, next) => {
        try {
            const authHeader = req.headers.authorization;

            if (!authHeader || !authHeader.startsWith('Bearer ')) {
                return next(new AuthError(401, 'Missing or invalid authorization header'));
            }

            const token = authHeader.slice(7);
            const payload = jwt.verify(token, jwtSecret);

            if (payload.type !== ACCESS_TOKEN_TYPE) {
                return next(new AuthError(401, 'Invalid token type'));
            }

            req.user = { id: payload.sub };
            return next();
        } catch (error) {
            if (error.name === 'TokenExpiredError') {
                return next(new AuthError(401, 'Token expired'));
            }
            return next(new AuthError(401, 'Invalid token'));
        }
    };
};

module.exports = createAuthMiddleware;
