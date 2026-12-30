// Almacén en memoria de ejemplo (los datos son ficticios).
export function createStore() {
  const rows = new Map([
    ['r1', { id: 'r1', title: 'Caso de prueba: login', owner: 'ana', dept: 'qa' }],
    ['r2', { id: 'r2', title: 'Caso de prueba: carrito', owner: 'luis', dept: 'qa' }],
    ['r3', { id: 'r3', title: 'Checklist de despliegue', owner: 'marta', dept: 'ops' }],
  ]);
  let seq = rows.size;
  return {
    get: (id) => rows.get(id),
    list: (dept) => [...rows.values()].filter((r) => r.dept === dept),
    all: () => [...rows.values()],
    create: ({ title, owner, dept }) => { const id = `r${++seq}`; const row = { id, title, owner, dept }; rows.set(id, row); return row; },
    update: (id, patch) => Object.assign(rows.get(id), patch),
    remove: (id) => rows.delete(id),
  };
}
