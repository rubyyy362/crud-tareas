function verificarLogin(req, res, next) {

    if (req.session.loggedin) {
        return next();
    }

    return res.status(401).send('Debes iniciar sesión');
}

module.exports = verificarLogin;