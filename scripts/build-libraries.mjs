import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const root = fileURLToPath(new URL('../', import.meta.url));
const supportedApiVersions = new Set(['1']);
const semver = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const plainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value) && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);

function unwrap(value) {
  let node = value;
  while (ts.isCallExpression(node) && node.arguments.length > 0) node = node.arguments[0];
  return node;
}
function objectProperty(node, key) {
  if (!ts.isObjectLiteralExpression(node)) return undefined;
  return node.properties.find(property => (ts.isPropertyAssignment(property) || ts.isMethodDeclaration(property) || ts.isShorthandPropertyAssignment(property)) && (ts.isIdentifier(property.name) || ts.isStringLiteral(property.name)) && property.name.text === key);
}
async function functionProperty(object, key, file, filename) {
  const property = objectProperty(object, key);
  if (!property) return false;
  if (ts.isMethodDeclaration(property)) return true;
  if (ts.isPropertyAssignment(property)) {
    if (ts.isArrowFunction(property.initializer) || ts.isFunctionExpression(property.initializer)) return true;
    if (!ts.isIdentifier(property.initializer)) return false;
    return referencesFunction(property.initializer.text, file, filename);
  }
  if (ts.isShorthandPropertyAssignment(property)) return referencesFunction(property.name.text, file, filename);
  return false;
}
function functionNode(node) { return ts.isArrowFunction(node) || ts.isFunctionExpression(node); }
function importTarget(filename, specifier) {
  if (!specifier.startsWith('.')) return undefined;
  const target = path.resolve(path.dirname(filename), specifier);
  const relative = path.relative(path.dirname(filename), target);
  if (relative.startsWith(`..${path.sep}`) || relative === '..' || path.isAbsolute(relative) || !/\.m?js$/i.test(target)) return undefined;
  return target;
}
async function referencesFunction(name, file, filename, visited = new Set()) {
  const key = `${filename}\0${name}`;
  if (visited.has(key)) return false;
  visited.add(key);
  for (const statement of file.statements) {
    if (ts.isFunctionDeclaration(statement) && statement.name?.text === name) return true;
    if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name) || declaration.name.text !== name || !declaration.initializer) continue;
        if (functionNode(declaration.initializer)) return true;
        if (ts.isIdentifier(declaration.initializer) && await referencesFunction(declaration.initializer.text, file, filename, visited)) return true;
      }
    }
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier) || !statement.importClause?.namedBindings || !ts.isNamedImports(statement.importClause.namedBindings)) continue;
    const binding = statement.importClause.namedBindings.elements.find(element => element.name.text === name);
    if (!binding) continue;
    const target = importTarget(filename, statement.moduleSpecifier.text);
    if (!target) return false;
    try { return await exportedFunction(target, binding.propertyName?.text ?? binding.name.text, visited); }
    catch { return false; }
  }
  return false;
}
async function exportedFunction(filename, exportName, visited = new Set()) {
  const key = `export:${filename}\0${exportName}`;
  if (visited.has(key)) return false;
  visited.add(key);
  const source = await readFile(filename, 'utf8');
  const file = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  for (const statement of file.statements) {
    const isExported = !!statement.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword);
    if (isExported && ts.isFunctionDeclaration(statement) && statement.name?.text === exportName) return true;
    if (isExported && ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name) && declaration.name.text === exportName && declaration.initializer) {
          if (functionNode(declaration.initializer)) return true;
          if (ts.isIdentifier(declaration.initializer) && await referencesFunction(declaration.initializer.text, file, filename, visited)) return true;
        }
      }
    }
    if (!ts.isExportDeclaration(statement) || !statement.exportClause || !ts.isNamedExports(statement.exportClause)) continue;
    const binding = statement.exportClause.elements.find(element => element.name.text === exportName);
    if (!binding) continue;
    const localName = binding.propertyName?.text ?? binding.name.text;
    if (statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
      const target = importTarget(filename, statement.moduleSpecifier.text);
      if (target && await exportedFunction(target, localName, visited)) return true;
    } else if (await referencesFunction(localName, file, filename, visited)) return true;
  }
  return false;
}
async function exportedLibrary(source, filename, manifest) {
  const file = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const statement = file.statements.find(node => ts.isVariableStatement(node) && node.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword) && node.declarationList.declarations.some(declaration => ts.isIdentifier(declaration.name) && declaration.name.text === 'library'));
  const declaration = statement?.declarationList.declarations.find(item => ts.isIdentifier(item.name) && item.name.text === 'library');
  if (!declaration?.initializer) throw new Error(`Library entry point must export named library: ${filename}`);
  const library = unwrap(declaration.initializer);
  for (const [key, expected] of [['id', manifest.id], ['version', manifest.version], ['apiVersion', manifest.apiVersion]]) {
    const property = objectProperty(library, key);
    if (!property || !ts.isPropertyAssignment(property) || !ts.isStringLiteral(property.initializer) || property.initializer.text !== expected) throw new Error(`Library identity ${key} disagrees with manifest: ${filename}`);
  }
  const dependenciesProperty = objectProperty(library, 'dependencies');
  const implementationDependencies = dependenciesProperty && ts.isPropertyAssignment(dependenciesProperty) ? unwrap(dependenciesProperty.initializer) : undefined;
  if (!implementationDependencies || !ts.isObjectLiteralExpression(implementationDependencies)) throw new Error(`Library must expose a dependencies object: ${filename}`);
  const dependencyEntries = Object.fromEntries(implementationDependencies.properties.flatMap(property => {
    if (!ts.isPropertyAssignment(property) || !(ts.isIdentifier(property.name) || ts.isStringLiteral(property.name)) || !ts.isStringLiteral(property.initializer)) throw new Error(`Library dependency versions must be static strings: ${filename}`);
    return [[property.name.text, property.initializer.text]];
  }));
  if (JSON.stringify(Object.fromEntries(Object.entries(manifest.dependencies).sort())) !== JSON.stringify(Object.fromEntries(Object.entries(dependencyEntries).sort()))) throw new Error(`Library dependencies disagree with manifest: ${filename}`);
  const resourceProperty = objectProperty(library, 'resources');
  const implementationResources = resourceProperty && ts.isPropertyAssignment(resourceProperty) ? unwrap(resourceProperty.initializer) : undefined;
  const resourceNames = implementationResources && ts.isArrayLiteralExpression(implementationResources) && implementationResources.elements.every(ts.isStringLiteral) ? implementationResources.elements.map(node => node.text) : undefined;
  if (!resourceNames || JSON.stringify(resourceNames) !== JSON.stringify(manifest.resources)) throw new Error(`Library resources disagree with manifest: ${filename}`);
  if (manifest.resources.length && !await functionProperty(library, 'configure', file, filename)) throw new Error(`Declared resources require configure(): ${filename}`);
  const servicesProperty = objectProperty(library, 'services');
  const services = servicesProperty && ts.isPropertyAssignment(servicesProperty) ? unwrap(servicesProperty.initializer) : undefined;
  if (!services || !ts.isObjectLiteralExpression(services)) throw new Error(`Library must expose a services object: ${filename}`);
  for (const name of manifest.services) if (!await functionProperty(services, name, file, filename)) throw new Error(`Declared service ${manifest.id}.${name} must be implemented: ${filename}`);
  const operationsProperty = objectProperty(library, 'operations');
  const operations = operationsProperty && ts.isPropertyAssignment(operationsProperty) ? unwrap(operationsProperty.initializer) : undefined;
  if (!operations || !ts.isObjectLiteralExpression(operations)) throw new Error(`Library must expose an operations object: ${filename}`);
  for (const name of manifest.operations) {
    const operationProperty = objectProperty(operations, name);
    const operation = operationProperty && ts.isPropertyAssignment(operationProperty) ? unwrap(operationProperty.initializer) : undefined;
    if (!operation || !ts.isObjectLiteralExpression(operation) || !await functionProperty(operation, 'validate', file, filename) || !await functionProperty(operation, 'execute', file, filename)) throw new Error(`Declared operation ${manifest.id}.${name} must implement validate and execute: ${filename}`);
  }
}

/** Discover and validate libraries, then emit a deterministic static registry. */
export async function generateRegistry({ projectRoot = root, outputFile = path.join(projectRoot, 'src/generated/libraries.js'), libraryRoots = [path.join(projectRoot, 'lib')], includeLibraryIds } = {}) {
  const manifests = [];
  for (const librariesRoot of libraryRoots) {
    const entries = (await readdir(librariesRoot, { withFileTypes: true })).filter(entry => entry.isDirectory()).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    for (const entry of entries) {
    const filename = path.join(librariesRoot, entry.name, 'manifest.json');
    let raw;
    try { raw = JSON.parse(await readFile(filename, 'utf8')); }
    catch (error) { if (error.code === 'ENOENT') continue; throw new Error(`Invalid library manifest ${filename}`); }
    if (includeLibraryIds && !includeLibraryIds.has(raw?.id)) continue;
    if (!plainObject(raw) || typeof raw.id !== 'string' || !/^[a-z][a-z0-9-]*$/.test(raw.id) || !semver.test(raw.version) || typeof raw.apiVersion !== 'string' || !supportedApiVersions.has(raw.apiVersion) || !plainObject(raw.dependencies) || !Array.isArray(raw.operations) || raw.operations.length === 0 || raw.operations.some(op => typeof op !== 'string' || !/^[a-z][a-zA-Z0-9]*$/.test(op)) || new Set(raw.operations).size !== raw.operations.length || !Array.isArray(raw.services) || raw.services.some(service => typeof service !== 'string' || !/^[a-z][a-zA-Z0-9]*$/.test(service)) || new Set(raw.services).size !== raw.services.length || !Array.isArray(raw.resources) || raw.resources.some(resource => typeof resource !== 'string' || !/^[a-z][a-zA-Z0-9]*$/.test(resource)) || new Set(raw.resources).size !== raw.resources.length || Object.keys(raw).some(key => !['id', 'version', 'apiVersion', 'dependencies', 'operations', 'services', 'resources'].includes(key))) throw new Error(`Invalid library declaration: ${filename}`);
    for (const version of Object.values(raw.dependencies)) if (typeof version !== 'string' || !semver.test(version)) throw new Error(`Invalid dependency version in ${filename}`);
    const implementation = path.join(librariesRoot, entry.name, 'index.js');
    let implementationSource;
    try { implementationSource = await readFile(implementation, 'utf8'); }
    catch { throw new Error(`Missing library entry point: ${implementation}`); }
    await exportedLibrary(implementationSource, implementation, raw);
    manifests.push({ ...raw, directory: entry.name, root: librariesRoot, implementation });
    }
  }
  const ids = new Set();
  for (const lib of manifests) { if (ids.has(lib.id)) throw new Error(`Duplicate library id: ${lib.id}`); ids.add(lib.id); }
  for (const lib of manifests) for (const [dependency, version] of Object.entries(lib.dependencies)) {
    if (!ids.has(dependency)) throw new Error(`Missing dependency ${dependency} required by ${lib.id}`);
    if (manifests.find(item => item.id === dependency).version !== version) throw new Error(`Incompatible dependency ${dependency} required by ${lib.id}`);
  }
  const visiting = new Set(), visited = new Set();
  function visit(id) { if (visiting.has(id)) throw new Error(`Cyclic library dependency at ${id}`); if (visited.has(id)) return; visiting.add(id); for (const dep of Object.keys(manifests.find(item => item.id === id).dependencies)) visit(dep); visiting.delete(id); visited.add(id); }
  for (const lib of manifests) visit(lib.id);
  manifests.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  const imports = manifests.map((lib, i) => {
    let specifier = path.relative(path.dirname(outputFile), lib.implementation).split(path.sep).join('/');
    if (!specifier.startsWith('.')) specifier = `./${specifier}`;
    return `import { library as library${i} } from ${JSON.stringify(specifier)};`;
  }).join('\n');
  const map = manifests.map((lib, i) => `  [${JSON.stringify(lib.id)}, library${i}],`).join('\n');
  const operations = manifests.map(lib => `  [${JSON.stringify(lib.id)}, Object.freeze(${JSON.stringify(lib.operations)})],`).join('\n');
  const services = manifests.map(lib => `  [${JSON.stringify(lib.id)}, Object.freeze(${JSON.stringify(lib.services)})],`).join('\n');
  const resources = manifests.map(lib => `  [${JSON.stringify(lib.id)}, Object.freeze(${JSON.stringify(lib.resources)})],`).join('\n');
  const generated = `${imports}\n\nexport const libraries = new Map(/** @type {Array<[string, unknown]>} */ ([\n${map}\n]));\nexport const libraryOperations = new Map([\n${operations}\n]);\nexport const libraryServices = new Map([\n${services}\n]);\nexport const libraryResources = new Map([\n${resources}\n]);\n`;
  const resolveDir = path.dirname(outputFile);
  await mkdir(resolveDir, { recursive: true });
  await writeFile(outputFile, generated);
  return manifests.map(({ id, version, apiVersion, dependencies, operations, services, resources }) => ({ id, version, apiVersion, dependencies, operations, services, resources }));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await generateRegistry();
