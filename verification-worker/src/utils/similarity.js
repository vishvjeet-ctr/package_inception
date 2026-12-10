const popularPackages = {
  npm: [
    '@google/genai',
    '@langchain/core',
    'axios',
    'chalk',
    'commander',
    'dotenv',
    'express',
    'lodash',
    'next',
    'react',
    'react-dom',
    'typescript',
    'vite',
  ],
  pypi: [
    'django',
    'flask',
    'numpy',
    'pandas',
    'pip',
    'pydantic',
    'pytest',
    'requests',
    'setuptools',
    'torch',
  ],
}

export function editDistance(left, right) {
  const previous = Array.from({ length: right.length + 1 }, (_, index) => index)
  for (let row = 1; row <= left.length; row += 1) {
    const current = [row]
    for (let column = 1; column <= right.length; column += 1) {
      current[column] = Math.min(
        current[column - 1] + 1,
        previous[column] + 1,
        previous[column - 1] + (left[row - 1] === right[column - 1] ? 0 : 1),
      )
    }
    previous.splice(0, previous.length, ...current)
  }
  return previous[right.length]
}

export function findSimilarPackages(packageName, ecosystem) {
  const normalized = packageName.toLowerCase()
  return (popularPackages[ecosystem] ?? [])
    .map((popularName) => {
      const distance = editDistance(normalized, popularName.toLowerCase())
      const similarity = 1 - distance / Math.max(normalized.length, popularName.length)
      return { packageName: popularName, distance, similarity: Number(similarity.toFixed(3)) }
    })
    .filter(({ packageName: popularName, distance, similarity }) =>
      popularName.toLowerCase() !== normalized &&
      distance <= 2 &&
      similarity >= 0.78,
    )
    .sort((left, right) => left.distance - right.distance || right.similarity - left.similarity)
    .slice(0, 3)
}
