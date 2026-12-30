import { createAuthApp } from './app.js';

const port = Number(process.env.PORT) || 4000;
const app = await createAuthApp(process.env);
app.listen(port, () => console.log(`auth-service escuchando en http://localhost:${port}`));
