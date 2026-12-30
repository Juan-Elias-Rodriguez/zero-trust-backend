import { createResourceApp } from './app.js';

const port = Number(process.env.PORT) || 4001;
const app = await createResourceApp(process.env);
app.listen(port, () => console.log(`resource-service (${process.env.RESOURCE_AUDIENCE}) en http://localhost:${port}`));
