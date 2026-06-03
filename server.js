const session = require('express-session');
const verificarLogin = require('./middleware/auth');
const express = require('express');
const path = require('path');
const app = express();
const db = require('./database');
const bcrypt = require('bcrypt');

app.use(express.json());
app.use(express.static('public'));

app.use(session({
    secret: 'crud-tareas-secreto',
    resave: false,
    saveUninitialized: false
}));

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.post('/registro', async (req, res) => {

    const { email, password } = req.body;

    try {

        const passwordCifrada = await bcrypt.hash(password, 10);

        db.run(
            'INSERT INTO usuarios (email, password) VALUES (?, ?)',
            [email, passwordCifrada],
            (err) => {

                if (err) {
                    return res.status(500).json({
                        error: 'Usuario ya existe'
                    });
                }

                res.json({
                    mensaje: 'Usuario registrado correctamente'
                });
            }
        );

    } catch (error) {

        res.status(500).json({
            error: 'Error al registrar usuario'
        });
    }
});


app.post('/login', (req, res) => {

    const { email, password } = req.body;

    db.get(
        'SELECT * FROM usuarios WHERE email = ?',
        [email],
        async (err, row) => {

            if (!row) {
                return res.status(401).json({
                    error: 'Usuario no encontrado'
                });
            }

            const coincide = await bcrypt.compare(
                password,
                row.password
            );

            if (!coincide) {
                return res.status(401).json({
                    error: 'Contraseña incorrecta'
                });
            }

            req.session.loggedin = true;
            req.session.email = row.email;

            res.json({
                mensaje: 'Login correcto'
            });
        }
    );
});

app.get('/tareas', verificarLogin, (req, res) => {

    db.all('SELECT * FROM tareas', [], (err, rows) => {
        res.json(rows);
    });
});

app.post('/tareas', verificarLogin, (req, res) => {
    const { titulo, estado } = req.body;

    db.run(
        'INSERT INTO tareas (titulo, estado) VALUES (?, ?)',
        [titulo, estado],
        function () {
            res.json({ id: this.lastID });
        }
    );
});

app.put('/tareas/:id', verificarLogin, (req, res) => {
    const { id } = req.params;
    const { titulo, estado } = req.body;

    db.run(
        'UPDATE tareas SET titulo=?, estado=? WHERE id=?',
        [titulo, estado, id]
    );
    res.json({});
});

app.delete('/tareas/:id', verificarLogin, (req, res) => {
    db.run('DELETE FROM tareas WHERE id=?', req.params.id);
    res.json({});
});


app.listen(3000, () => {
    console.log('Servidor corriendo en http://localhost:3000');
});